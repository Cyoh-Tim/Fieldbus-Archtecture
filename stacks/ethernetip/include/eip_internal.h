#ifndef EIP_INTERNAL_H
#define EIP_INTERNAL_H

#include <pthread.h>
#include <stdint.h>

#include "eip_stack.h"

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

typedef struct {
    uint16_t instance;
    uint16_t size;
    uint8_t *data;
    int is_input; /* 1 = produced (T->O), 0 = consumed (O->T) / config */
} eip_assembly_t;

typedef struct {
    int in_use;
    uint32_t o2t_conn_id;
    uint32_t t2o_conn_id;
    uint16_t o2t_size;
    uint16_t t2o_size;
    uint8_t o2t_run_idle; /* 1 = O->T real-time format is 32-bit Run/Idle */
    uint32_t o2t_rpi_us;
    uint32_t t2o_rpi_us;
    uint32_t originator_ip; /* host order; 0 when Forward Open had no TCP peer */
    uint32_t peer_ip;       /* T->O destination, host order */
    uint16_t peer_udp_port;
    int t2o_dst_fixed; /* 1 once the produce destination is chosen */
    uint32_t o2t_seq; /* last accepted O->T encapsulation sequence */
    uint8_t o2t_seq_valid; /* 0 until the first O->T sets the baseline */
    uint16_t o2t_cip_seq;  /* last CIP sequence whose data was applied */
    uint8_t o2t_cip_valid;
    uint32_t t2o_seq;
    uint64_t last_rx_ns;
    uint64_t last_tx_ns; /* next Class1 produce due (0 = immediately) */
    uint16_t conn_serial;
    uint16_t vendor_id;
    uint32_t originator_serial;
    uint8_t timeout_multiplier;
    uint8_t exclusive_owner; /* 1 = this connection owns the output assembly */
    uint8_t conn_kind;       /* EIP_CONN_EO / EIP_CONN_INPUT_ONLY / EIP_CONN_LISTEN_ONLY */
    uint8_t t2o_multicast;   /* 1 when T->O uses multicast */
    uint8_t t2o_producer;    /* 1 when this slot emits T->O frames */
    uint8_t t2o_fv;          /* T->O fixed/variable flag from NCP */
    uint8_t t2o_prio;        /* T->O priority from NCP */
    uint8_t transport;       /* transport type/trigger byte */
    uint8_t o2t_seen; /* 0 until an O->T refreshes the watchdog */
    uint32_t watchdog_us; /* derived close timeout */
    /* CPF: item count(2) + seq addr(12) + connected hdr(4) + seq(2) + data */
    uint8_t last_produce[20 + EIP_ASSEMBLY_SIZE_MAX];
    size_t last_produce_len;
    int produce_ready;
} eip_class1_conn_t;

#define EIP_CONN_EO          0u
#define EIP_CONN_INPUT_ONLY  1u
#define EIP_CONN_LISTEN_ONLY 2u

typedef struct {
    int fd;
    int active;
    uint32_t session;
    uint32_t peer_ip; /* host-order IPv4 */
    uint64_t last_rx_ns;
    uint8_t rx[EIP_TCP_RX_MAX];
    size_t rx_len;
    uint8_t tx[EIP_TCP_BUF_MAX];
    size_t tx_len;
    size_t tx_off;
} eip_tcp_client_t;

typedef struct {
    int fd;
    int active;
    int hs_done; /* 0 until SSL_accept completes (non-blocking) */
    SSL *ssl;
    uint32_t peer_ip;
    uint64_t last_rx_ns;
    uint8_t rx[EIP_TCP_BUF_MAX];
    size_t rx_len;
    uint8_t tx[EIP_TCP_BUF_MAX];
    size_t tx_len;
    size_t tx_off;
} eip_tls_client_t;

typedef struct {
    uint32_t handle;
    uint32_t owner_id; /* TCP/TLS connection id; never 0 when in use */
} eip_session_slot_t;

struct eip_stack {
    eip_cfg_t cfg;
    eip_transport_ops_t tops;
    int tops_set;

    int listen_fd;
    int udp_fd;
    int udp_encap_fd; /* UDP on the encapsulation port (ListIdentity browse) */
    int originator_fd;
    uint64_t originator_ctx_seq;
    int originator_backoff_ms;
    uint64_t originator_retry_not_before_ns;
    uint32_t bind_ip_host;   /* host order; 0 when listening on 0.0.0.0 */
    uint32_t encap_local_ip; /* host order; interface that received this encap */
    int running;

    uint32_t next_session;
    uint32_t session_secret; /* per-boot XOR; handles are not sequential */
    eip_session_slot_t sessions[EIP_CLASS3_SESSIONS_MAX];
    int n_sessions;
    uint32_t next_conn_id;
    /* SendRRData context for the CIP request currently being routed. */
    uint32_t rr_originator_ip; /* host order; 0 for mock / unknown */
    int rr_t2o_sockaddr;       /* 1 when valid AF_INET CPF 0x8001 was present */
    uint16_t rr_t2o_port;      /* host order sin_port from 0x8001 (0 = default 2222) */
    int rr_reply_t2o_sockaddr; /* 1 to append 0x8001 item to SendRRData reply */
    uint32_t rr_reply_t2o_ip;
    uint16_t rr_reply_t2o_port;

    eip_tcp_client_t clients[EIP_TCP_CLIENTS_MAX];
    int tcp_poll_cursor;
    eip_class1_conn_t class1[EIP_CLASS1_CONN_MAX];

    eip_assembly_t assemblies[EIP_ASSEMBLY_INSTANCES_MAX];
    int assembly_count;

    uint8_t *input_data;
    uint16_t input_size;
    uint8_t *output_data;
    uint16_t output_size;
    uint8_t *config_data;
    uint16_t config_size;

    /* TLS-PSK listener for the repository profile (security_class >= 2).
     * Not ODVA CIP Security. */
    SSL_CTX *tls_ctx;
    int tls_listen_fd;
    eip_tls_client_t tls_clients[EIP_TLS_CLIENTS_MAX];
    int tls_poll_cursor;

    uint16_t config_consistency;
    uint8_t device_state; /* Identity state */

    /* QoS object, Vol 2 attribute order. */
    uint8_t qos_8021q_enable; /* attr 1 */
    uint8_t dscp_ptp_event;   /* attr 2 */
    uint8_t dscp_ptp_general; /* attr 3 */
    uint8_t dscp_urgent;      /* attr 4 */
    uint8_t dscp_scheduled;   /* attr 5 — Class 1 UDP */
    uint8_t dscp_high;        /* attr 6 */
    uint8_t dscp_low;         /* attr 7 */
    uint8_t dscp_explicit;    /* attr 8 — TCP / UDP encapsulation */

    /* ACD */
    int acd_conflict;
    uint32_t acd_activity; /* bitmask / counter for TCP/IP attr */

    /* LLDP (TX-only profile for first-time cert path) */
    uint32_t lldp_enable_flags;
    uint16_t lldp_tx_interval_sec;
    uint16_t lldp_tx_hold;
    uint32_t lldp_sys_uptime_sec;
    uint32_t lldp_last_change_sec;
    uint8_t lldp_last_frame[512];
    size_t lldp_last_frame_len;
    uint64_t lldp_last_tx_ns;
    uint64_t lldp_uptime_anchor_ns;
    int lldp_fd; /* AF_PACKET, -1 when closed */
    int lldp_ifindex;
    uint8_t lldp_mac[6];
    int lldp_mac_set;
    int lldp_tx_error_logged;

    /* Real-time accounting */
    uint64_t last_poll_ns;
    uint64_t max_poll_ns;
    uint32_t class1_timeouts;

    pthread_mutex_t lock;
    char last_error[128];
};

int eip_encap_process(eip_stack_t *s, const uint8_t *req, size_t req_len,
                      uint8_t *resp, size_t resp_cap, size_t *resp_len,
                      uint32_t owner_id);

/* Identity attr 5 (Status) and attr 8 (State). ListIdentity must copy these. */
uint16_t eip_identity_status(const eip_stack_t *s);
uint8_t eip_identity_state(const eip_stack_t *s);

/* Apply QoS DSCP values to open sockets (Class 1 = Scheduled, explicit = Explicit). */
void eip_stack_apply_qos(eip_stack_t *s);

/* Host-order IPv4 of a connected or bound socket. 0 if unknown. */
uint32_t eip_ipv4_local(int fd);
void eip_encap_drop_owner(eip_stack_t *s, uint32_t owner_id);
/* Close one accepted TCP client. Also clears originator_fd when it is this fd. */
void eip_tcp_client_drop(eip_stack_t *s, eip_tcp_client_t *c);

#define EIP_ENCAP_OWNER_MOCK 0x80000001u
#define EIP_ENCAP_OWNER_TCP  0x10000000u
#define EIP_ENCAP_OWNER_TLS  0x20000000u

static inline uint32_t eip_tcp_owner_id(int slot)
{
    return EIP_ENCAP_OWNER_TCP | (uint32_t)(slot + 1);
}

static inline uint32_t eip_tls_owner_id(int slot)
{
    return EIP_ENCAP_OWNER_TLS | (uint32_t)(slot + 1);
}

/* CIP request auth (SendRR fills these; originator mock Set uses both). */
#define EIP_CIP_AUTH_SESSION 0x01u /* registered session owned by this conn */
#define EIP_CIP_AUTH_SECURE  0x02u /* HMAC verified, TLS-PSK, or security_class 0 */

int eip_cip_route(eip_stack_t *s, const uint8_t *req, size_t req_len,
                  uint8_t *resp, size_t resp_cap, size_t *resp_len);
int eip_cip_route_auth(eip_stack_t *s, unsigned auth, const uint8_t *req,
                       size_t req_len, uint8_t *resp, size_t resp_cap,
                       size_t *resp_len);

int eip_cm_forward_open(eip_stack_t *s, const uint8_t *data, size_t len,
                        int large, uint8_t *resp, size_t resp_cap,
                        size_t *resp_len);
int eip_cm_forward_close(eip_stack_t *s, const uint8_t *data, size_t len,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len);

int eip_io_handle_udp(eip_stack_t *s, const uint8_t *frame, size_t len,
                      uint32_t src_ip, uint16_t src_port);
void eip_io_produce(eip_stack_t *s);
uint32_t eip_multicast_addr(const eip_stack_t *s);
void eip_class1_close_conn(eip_stack_t *s, eip_class1_conn_t *c);

int eip_assembly_init(eip_stack_t *s);
void eip_assembly_fini(eip_stack_t *s);
eip_assembly_t *eip_assembly_find(eip_stack_t *s, uint16_t instance);
int eip_assembly_read(eip_stack_t *s, uint16_t instance, uint8_t *dst,
                      size_t *inout_len);
int eip_assembly_write(eip_stack_t *s, uint16_t instance, const uint8_t *src,
                       size_t len);

int eip_path_append_class(uint8_t *path, size_t cap, size_t *used,
                          uint16_t class_id);
int eip_path_append_instance(uint8_t *path, size_t cap, size_t *used,
                             uint16_t instance);
int eip_path_append_attribute(uint8_t *path, size_t cap, size_t *used,
                              uint16_t attribute);
int eip_path_append_ansi_tag(uint8_t *path, size_t cap, size_t *used,
                             const char *tag);
int eip_path_parse(const uint8_t *path, size_t path_bytes, uint16_t *class_id,
                   uint16_t *instance, uint16_t *attribute, char *tag,
                   size_t tag_cap);

uint64_t eip_now_ns(void);

/* Read one encapsulation message, reassembling TCP segments until the
 * header length is satisfied. timeout_ms / deadline_ns covers the whole read.
 * Returns the byte count, or a negative errno. */
int eip_originator_recv_encap(int fd, uint8_t *buf, size_t cap, int timeout_ms);
int eip_originator_recv_encap_until(int fd, uint8_t *buf, size_t cap,
                                    uint64_t deadline_ns);
void eip_originator_drop(eip_stack_t *s);
int eip_originator_ensure_connected(eip_stack_t *s);

/* CIP Vol 1: timeout = 4 * RPI * 2^N, N = 0..7. N = 0 is valid (4*RPI).
 * Forward Open rejects N > 7 with 0x0133. The shift stays capped so a
 * corrupt stored multiplier cannot shift by 8..255.
 */
/* Until the first O->T, the inactivity timer is at least this long.
 * ethernetip.md M5 writes max(RPI×multiplier, 10s). The CIP clause for
 * that initial value is unconfirmed in the handoff; 10 s is the
 * convention the T11-13 oracle names. */
#define EIP_CLASS1_FIRST_PACKET_GRACE_US 10000000u

static inline uint32_t eip_class1_watchdog_us(uint32_t rpi_us,
                                              uint8_t timeout_mult)
{
    if (rpi_us == 0) {
        rpi_us = 8000;
    }
    unsigned shift = timeout_mult > 7u ? 7u : (unsigned)timeout_mult;
    uint64_t us = (uint64_t)rpi_us * 4ull * (1ull << shift);
    if (us > 0xffffffffull) {
        return 0xffffffffu;
    }
    return (uint32_t)us;
}

/* Class1 watchdog — close stale connections */
void eip_io_watchdog(eip_stack_t *s);

/* LLDP TX helpers */
int eip_lldp_build(eip_stack_t *s);
void eip_lldp_poll(eip_stack_t *s);
void eip_lldp_close(eip_stack_t *s);

#endif /* EIP_INTERNAL_H */
