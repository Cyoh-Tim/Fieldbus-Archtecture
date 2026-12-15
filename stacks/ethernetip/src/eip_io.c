#include "eip_endian.h"
#include "eip_internal.h"

#include <errno.h>
#include <string.h>

#include "logger.h"

int eip_io_handle_udp(eip_stack_t *s, const uint8_t *frame, size_t len,
                      uint32_t src_ip, uint16_t src_port)
{
    if (len < 2) {
        return -EINVAL;
    }
    uint16_t items = eip_rd_le16(frame);
    size_t off = 2;
    uint32_t conn_id = 0;
    uint32_t seq = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    for (uint16_t i = 0; i < items; i++) {
        if (off + 4 > len) {
            return -EINVAL;
        }
        uint16_t type = eip_rd_le16(frame + off);
        uint16_t length = eip_rd_le16(frame + off + 2);
        off += 4;
        if (off + length > len) {
            return -EINVAL;
        }
        if (type == EIP_ITEM_SEQ_ADDR && length >= 8) {
            conn_id = eip_rd_le32(frame + off);
            seq = eip_rd_le32(frame + off + 4);
        } else if (type == EIP_ITEM_CONNECTED_DATA) {
            payload = frame + off;
            payload_len = length;
        }
        off += length;
    }

    if (!payload) {
        return -EINVAL;
    }

    eip_class1_conn_t *c = NULL;
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        if (s->class1[i].in_use && s->class1[i].o2t_conn_id == conn_id) {
            c = &s->class1[i];
            break;
        }
    }
    if (!c) {
        return -ENOENT;
    }

    /* Drop a guessed Connection ID from anywhere but the Originator.
     * Do not refresh the watchdog or move the T->O destination. */
    if (c->originator_ip != 0 && src_ip != c->originator_ip) {
        LOG_WARN("ethernetip",
                 "Class1 O->T dropped: source %u.%u.%u.%u is not originator "
                 "%u.%u.%u.%u (O->T id 0x%08x)",
                 (src_ip >> 24) & 0xff, (src_ip >> 16) & 0xff,
                 (src_ip >> 8) & 0xff, src_ip & 0xff,
                 (c->originator_ip >> 24) & 0xff,
                 (c->originator_ip >> 16) & 0xff,
                 (c->originator_ip >> 8) & 0xff, c->originator_ip & 0xff,
                 c->o2t_conn_id);
        return 0;
    }
    /* Encapsulation sequence: a packet that is not strictly newer than the
     * last accepted one is a reorder or a duplicate. Drop it before the
     * destination or the output image moves (ethernetip.md M6). The first
     * packet sets the baseline, including sequence 0. Compare is modular.
     */
    if (c->o2t_seq_valid && (int32_t)(seq - c->o2t_seq) <= 0) {
        return 0;
    }

    /* Fixed-size Class 1 connection: Connected Data must contain the
     * 2-byte CIP sequence count, optional 4-byte Run/Idle header, and
     * the exact output assembly byte count (OpENer
     * NotifyAssemblyConnectedDataReceived). Drop mismatched lengths
     * before advancing sequence, watchdog, or T->O destination.
     * For standard connections (o2t_size == output_size + 2 or + 6),
     * expected_len equals c->o2t_size; legacy o2t_size == output_size
     * connections (before A20261018-2) still carry 2 + output_size on
     * the wire.
     */
    size_t expected_len;
    if (c->conn_kind != EIP_CONN_EO) {
        /* Input Only / Listen Only heartbeat O->T carries only 2-byte CIP seq. */
        expected_len = 2u;
    } else {
        expected_len = 2u + (c->o2t_run_idle ? 4u : 0u) + (size_t)s->output_size;
    }
    if (payload_len != expected_len) {
        LOG_WARN("ethernetip",
                 "Class1 O->T length %zu != expected %zu (o2t_size=%u, "
                 "run_idle=%u) — dropped",
                 payload_len, expected_len, c->o2t_size, c->o2t_run_idle);
        return 0;
    }

    c->o2t_seq = seq;
    c->o2t_seq_valid = 1;

    /* Real connections fix the destination at Forward Open. Mock UCMM has
     * no Originator address, so the first accepted O->T supplies one and
     * later packets do not move it. */
    if (!c->t2o_dst_fixed) {
        c->peer_ip = src_ip;
        c->peer_udp_port = src_port;
        c->t2o_dst_fixed = 1;
    }

    if (c->conn_kind != EIP_CONN_EO) {
        uint16_t cip_seq = eip_rd_le16(payload);
        c->last_rx_ns = eip_now_ns();
        c->o2t_seen = 1;
        if (!c->o2t_cip_valid || cip_seq != c->o2t_cip_seq) {
            c->o2t_cip_seq = cip_seq;
            c->o2t_cip_valid = 1;
        }
        return 0;
    }

    const uint8_t *data = payload;
    size_t dlen = payload_len;
    int have_cip = 0;
    uint16_t cip_seq = 0;
    if (dlen >= 2) {
        cip_seq = eip_rd_le16(data);
        data += 2;
        dlen -= 2;
        have_cip = 1;
    }
    int idle = 0;
    if (c->o2t_run_idle) {
        /* 32-bit header, little-endian. Bit 0 = 1 Run, 0 Idle (PROGRAM). */
        if (dlen < 4) {
            LOG_WARN("ethernetip",
                     "Class1 O->T run/idle header short (%zu bytes)", dlen);
            c->last_rx_ns = eip_now_ns();
            c->o2t_seen = 1;
            return 0;
        }
        uint32_t hdr = eip_rd_le32(data);
        data += 4;
        dlen -= 4;
        idle = (hdr & 1u) == 0;
    }
    /* Watchdog refreshes even when the CIP sequence repeats. */
    c->last_rx_ns = eip_now_ns();
    c->o2t_seen = 1;
    if (have_cip && c->o2t_cip_valid && cip_seq == c->o2t_cip_seq) {
        return 0;
    }
    if (have_cip) {
        c->o2t_cip_seq = cip_seq;
        c->o2t_cip_valid = 1;
    }
    if (idle) {
        /* Idle must not leave the last Run image driving outputs. */
        if (s->output_data && s->output_size > 0) {
            memset(s->output_data, 0, s->output_size);
        }
        return 0;
    }
    if (s->output_data && dlen > 0) {
        size_t n = dlen;
        if (n > s->output_size) {
            n = s->output_size;
        }
        memcpy(s->output_data, data, n);
    }
    return 0;
}

void eip_class1_close_conn(eip_stack_t *s, eip_class1_conn_t *c)
{
    if (!s || !c || !c->in_use) {
        return;
    }
    int was_mcast_producer = c->t2o_multicast && c->t2o_producer;
    uint32_t saved_t2o_id = c->t2o_conn_id;
    uint32_t saved_t2o_seq = c->t2o_seq;
    uint64_t saved_last_tx = c->last_tx_ns;

    c->in_use = 0;
    c->exclusive_owner = 0;
    c->t2o_producer = 0;

    if (!was_mcast_producer) {
        return;
    }

    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *other = &s->class1[i];
        if (!other->in_use || other == c) {
            continue;
        }
        if (other->t2o_multicast && other->conn_kind != EIP_CONN_LISTEN_ONLY) {
            other->t2o_producer = 1;
            other->t2o_conn_id = saved_t2o_id;
            other->t2o_seq = saved_t2o_seq;
            other->last_tx_ns = saved_last_tx;
            return;
        }
    }

    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *lo = &s->class1[i];
        if (lo->in_use && lo->conn_kind == EIP_CONN_LISTEN_ONLY) {
            LOG_INFO("ethernetip",
                     "Closing Listen Only conn O->T=%u: multicast producer closed",
                     lo->o2t_conn_id);
            lo->in_use = 0;
            lo->exclusive_owner = 0;
            lo->t2o_producer = 0;
        }
    }
}

void eip_io_watchdog(eip_stack_t *s)
{
    uint64_t now = eip_now_ns();
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *c = &s->class1[i];
        if (!c->in_use) {
            continue;
        }
        uint32_t wd = c->watchdog_us;
        if (wd == 0) {
            uint32_t rpi = c->o2t_rpi_us ? c->o2t_rpi_us : s->cfg.rpi_us;
            wd = eip_class1_watchdog_us(rpi, c->timeout_multiplier);
            c->watchdog_us = wd;
        }
        /* First O->T has not arrived. Use max(RPI×multiplier, 10s). */
        if (!c->o2t_seen && wd < EIP_CLASS1_FIRST_PACKET_GRACE_US) {
            wd = EIP_CLASS1_FIRST_PACKET_GRACE_US;
        }
        if (c->last_rx_ns == 0) {
            c->last_rx_ns = now;
            continue;
        }
        if (now - c->last_rx_ns > (uint64_t)wd * 1000ull) {
            LOG_WARN("ethernetip",
                     "Class1 watchdog: conn_id O->T=%u timed out after %uus",
                     c->o2t_conn_id, wd);
            eip_class1_close_conn(s, c);
            s->class1_timeouts++;
        }
    }
}

void eip_io_produce(eip_stack_t *s)
{
    uint64_t now = eip_now_ns();
    for (int i = 0; i < EIP_CLASS1_CONN_MAX; i++) {
        eip_class1_conn_t *c = &s->class1[i];
        if (!c->in_use || !c->t2o_producer || c->peer_udp_port == 0) {
            continue;
        }
        uint32_t rpi = c->t2o_rpi_us ? c->t2o_rpi_us : s->cfg.rpi_us;
        if (rpi == 0) {
            rpi = 8000;
        }
        uint64_t period_ns = (uint64_t)rpi * 1000ull;
        /* last_tx_ns = next due (0 = due immediately). Keep RPI phase. */
        if (c->last_tx_ns != 0 && now < c->last_tx_ns) {
            continue;
        }

        uint8_t *frame = c->last_produce;
        size_t cap = sizeof(c->last_produce);
        size_t need = 20u + (size_t)s->input_size;
        if (need > cap) {
            LOG_ERROR("ethernetip",
                      "Class1 produce overflow need=%zu cap=%zu input=%u",
                      need, cap, s->input_size);
            continue;
        }
        size_t off = 0;
        eip_wr_le16(frame + off, 2);
        off += 2;
        eip_wr_le16(frame + off, EIP_ITEM_SEQ_ADDR);
        off += 2;
        eip_wr_le16(frame + off, 8);
        off += 2;
        eip_wr_le32(frame + off, c->t2o_conn_id);
        off += 4;
        eip_wr_le32(frame + off, ++c->t2o_seq);
        off += 4;

        uint16_t data_len = (uint16_t)(2 + s->input_size);
        eip_wr_le16(frame + off, EIP_ITEM_CONNECTED_DATA);
        off += 2;
        eip_wr_le16(frame + off, data_len);
        off += 2;
        eip_wr_le16(frame + off, (uint16_t)(c->t2o_seq & 0xffff));
        off += 2;
        if (s->input_data && s->input_size) {
            if (off + s->input_size > cap) {
                LOG_ERROR("ethernetip", "Class1 produce truncated");
                continue;
            }
            memcpy(frame + off, s->input_data, s->input_size);
            off += s->input_size;
        }

        c->last_produce_len = off;
        c->produce_ready = 1;
        if (c->last_tx_ns == 0) {
            c->last_tx_ns = now + period_ns;
        } else {
            c->last_tx_ns += period_ns;
            if (c->last_tx_ns <= now) {
                c->last_tx_ns = now + period_ns;
            }
        }

        if (s->tops_set && s->tops.udp_send) {
            uint32_t be = ((c->peer_ip >> 24) & 0xff) |
                          ((c->peer_ip >> 8) & 0xff00) |
                          ((c->peer_ip << 8) & 0xff0000) |
                          ((c->peer_ip << 24) & 0xff000000);
            s->tops.udp_send(s->tops.ctx, frame, off, be, c->peer_udp_port);
            c->produce_ready = 0;
        }
    }
}
