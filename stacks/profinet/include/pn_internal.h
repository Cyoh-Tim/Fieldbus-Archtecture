#ifndef PN_INTERNAL_H
#define PN_INTERNAL_H

#include "pn_stack.h"

#include <pthread.h>
#include <netinet/in.h>

#define PN_TXQ_MAX 8
#define PN_RPC_ASM_MAX 8192

typedef struct {
    uint8_t data[PN_FRAME_MAX];
    size_t len;
} pn_frame_t;

/* One IODataObject or IOCS entry from IOCRBlockReq. frame_off is the
 * C_SDU offset of the data (IODataObject) or of the status byte (IOCS). */
#define PN_IOCR_REF_MAX 8
typedef struct {
    uint32_t api;
    uint16_t slot;
    uint16_t subslot;
    uint16_t frame_off;
} pn_iocr_ref_t;

/* One submodule from ExpectedSubmoduleBlockReq. Lengths are the
 * DataDescription SubmoduleDataLength for that direction (0 if absent). */
#define PN_EXP_SUB_MAX 16
/* Saved RTA frame for one retransmission. A notification is ~60 octets. */
#define PN_ALARM_FRAME_MAX 128
typedef struct {
    /* p-net pf_alarm_apmx_activate. DATA SendSeqNum is send_seq.
     * ACK-RTA SendSeqNum is send_seq_o. Both DATA and ACK use ack_seq
     * (exp_seq_count_o) as AckSeqNum. exp_seq is the controller
     * SendSeqNum the device will accept next. */
    uint16_t send_seq;
    uint16_t send_seq_o;
    uint16_t ack_seq;
    uint16_t exp_seq;
    uint16_t retries_left;
    int wait_ack;
    uint64_t ack_due_ns;
    uint8_t frame[PN_ALARM_FRAME_MAX];
    size_t frame_len;
} pn_alarm_ch_t;

typedef struct {
    uint32_t api;
    uint16_t slot;
    uint32_t mod_ident;
    uint16_t subslot;
    uint32_t sub_ident;
    uint16_t props;
    uint16_t in_len;
    uint16_t out_len;
    uint8_t in_iops;
    uint8_t out_iops;
    uint8_t has_in;
    uint8_t has_out;
} pn_exp_sub_t;

typedef struct {
    uint8_t uuid[PN_UUID_LEN];
    uint16_t session_key;
    uint16_t in_frame_id;
    uint16_t out_frame_id;
    /* IOCRBlockReq IOCRReference, echoed in IOCRBlockRes. have_* is set
     * when that direction's request block was present (reference 0 is
     * still echoed). Without a request block the response keeps 1 / 2. */
    uint16_t in_iocr_ref;
    uint16_t out_iocr_ref;
    int have_in_iocr;
    int have_out_iocr;
    uint16_t in_data_len;  /* legacy: no IODataObject list → DataLength-1 */
    uint16_t out_data_len;
    uint16_t in_csdu_len;  /* IOCR DataLength when a layout was parsed */
    uint16_t out_csdu_len;
    int have_in_layout;
    int have_out_layout;
    pn_iocr_ref_t in_io[PN_IOCR_REF_MAX];
    uint8_t in_io_n;
    pn_iocr_ref_t in_iocs[PN_IOCR_REF_MAX];
    uint8_t in_iocs_n;
    pn_iocr_ref_t out_io[PN_IOCR_REF_MAX];
    uint8_t out_io_n;
    pn_iocr_ref_t out_iocs[PN_IOCR_REF_MAX];
    uint8_t out_iocs_n;
    pn_exp_sub_t exp_sub[PN_EXP_SUB_MAX];
    uint8_t exp_sub_n;
    uint16_t send_clock_factor; /* O→T IOCR; 0 = not negotiated */
    uint16_t reduction_ratio;   /* O→T IOCR; 0 = not negotiated */
    uint16_t in_send_clock_factor; /* input IOCR; 0 = not negotiated */
    uint16_t in_reduction_ratio;   /* input IOCR; 0 = not negotiated */
    uint8_t initiator_mac[6];
    uint8_t initiator_uuid[PN_UUID_LEN]; /* CMInitiatorObjectUUID */
    int have_initiator_uuid;
    int startup_advanced; /* ARProperties bit 30; ARServerBlock only then */
    int reject_dcp_set;   /* ARProperties bit 27 RejectDCPsetRequests */
    uint16_t initiator_udp_rt_port; /* CMInitiatorUDPRTPort; RT marker, not RPC dest */
    uint16_t cmi_activity_factor; /* CMInitiatorActivityTimeoutFactor; 0 = 2 s */
    uint32_t owner_ip; /* host-order IPv4 of Connect sender; 0 = unset */
    int established;
    int prm_end;
    int app_ready;
    int saw_rt; /* at least one matching O→T RTC1 received */
    int have_rx_cycle; /* at least one O→T frame passed cycle check */
    uint16_t last_rx_cycle;
    uint16_t data_hold_factor; /* 0 = PN_AR_DATA_HOLD_CYCLES */
    uint64_t last_rt_rx_ns;
    uint64_t last_cmi_ns;
    /* Alarm CR. dst_ref is the controller LocalAlarmReference
     * (AlarmDstEndpoint). src_ref is the device reference announced in
     * AlarmCRBlockRes. timeout factor is ×100 ms; 0 does not arm the
     * ACK timer. Two channels: [0] low, [1] high, each with its own
     * sequence. At activation send_seq and exp_seq are 0xFFFF, and
     * send_seq_o and ack_seq are 0xFFFE. The first DATA is therefore
     * SendSeqNum 0xFFFF / AckSeqNum 0xFFFE. */
    uint16_t alarm_dst_ref;
    uint16_t alarm_src_ref;
    uint16_t rta_timeout_factor;
    uint16_t rta_retries;
    int have_alarm_cr;
    pn_alarm_ch_t alarm_ch[2];
} pn_ar_t;

/* CMI activity stays armed until the controller shows liveness
 * (O→T RTC1, or PrmEnd / ApplicationReady). Our own RTC1 TX does not
 * count. The window is CMInitiatorActivityTimeoutFactor × 100 ms when
 * Connect carried a non-zero factor, otherwise 2 s. After liveness,
 * data-hold is factor × negotiated O→T period.
 * Period = SendClockFactor × ReductionRatio × 31.25 µs (output CR).
 * Factor is IOCR DataHoldFactor, else WatchdogFactor, else 3.
 * cfg.cycle_us is not used. A zero SendClockFactor or ReductionRatio
 * keeps that same CMI window (O→T refreshes it) so the AR is still
 * reclaimed.
 * RTC1 transmit uses the input CR (in_send_clock_factor ×
 * in_reduction_ratio × 31.25 µs) when that period is at least
 * cfg.cycle_us. A missing input clock, or one shorter than
 * cfg.cycle_us, keeps cfg.cycle_us as the send interval. */
#define PN_SEND_CLOCK_BASE_NS        31250ull
#define PN_AR_DATA_HOLD_CYCLES       3
#define PN_CMI_ACTIVITY_TIMEOUT_NS   2000000000ull

#define PN_IM1_FUNC_LEN 32
#define PN_IM1_LOC_LEN  22
#define PN_IM2_DATE_LEN 16
#define PN_IM3_DESC_LEN 54
#define PN_IM4_SIG_LEN  54

/* Delayed Identify.Res queue. Slot key is (requester MAC, Xid). */
#define PN_DCP_IDENT_PENDING_MAX 4
typedef struct {
    int used;
    uint8_t dst[6];
    uint32_t xid;
    uint64_t due_ns;
} pn_dcp_ident_pend_t;

struct pn_stack {
    pn_cfg_t cfg;
    int running;
    int fd_eth;
    int fd_rpc;
    int fd_snmp;
    int ifindex;
    pn_eth_ops_t eth_ops;
    int use_eth_ops;
    int rpc_mock_mode;

    pn_ar_t ar;
    uint8_t input_image[PN_IO_MAX];
    uint8_t output_image[PN_IO_MAX];
    uint16_t cycle_counter;
    uint64_t last_rt_ns; /* next RTC1 due (0 = immediately); abs phase */
    uint64_t last_lldp_ns;
    uint64_t start_ns;

    uint8_t last_rpc_resp[PN_FRAME_MAX];
    size_t last_rpc_resp_len;

    char im1_function[PN_IM1_FUNC_LEN];
    char im1_location[PN_IM1_LOC_LEN];
    char im2_date[PN_IM2_DATE_LEN];
    char im3_desc[PN_IM3_DESC_LEN];
    uint8_t im4_sig[PN_IM4_SIG_LEN];

    struct sockaddr_in rpc_peer;
    int rpc_peer_set;
    uint8_t pending_rpc_tx[PN_FRAME_MAX];
    size_t pending_rpc_tx_len;
    uint64_t pending_rpc_tx_ns; /* last ApplicationReady send; 0 = not yet */

    pthread_mutex_t io_lock;

    /* CL DCE/RPC reassembly. One activity at a time (single AR). */
    uint8_t rpc_asm[PN_RPC_ASM_MAX];
    size_t rpc_asm_len;
    uint16_t rpc_asm_next;
    uint32_t rpc_asm_seq;
    uint8_t rpc_asm_act[PN_UUID_LEN];
    int rpc_asm_on;
    int rpc_asm_be;

    /* Delayed DCP Identify.Res (ResponseDelay, 10 ms units).
     * A repeat of (dst, xid) is a retransmission and does not take
     * another slot. A new key when every slot is used is ignored;
     * responses already waiting stay. Each slot has its own due time. */
    pn_dcp_ident_pend_t dcp_ident_q[PN_DCP_IDENT_PENDING_MAX];

    /* Non-volatile shadow. nvm_on is set only when ops are installed.
     * The image is the permanent copy (p-net cmina_nonvolatile_dcp_ase):
     * a temporary DCP Set clears that field here and saves. I&M1–4 are
     * stored on Write. Without ops, nothing is saved. */
    pn_nvm_ops_t nvm_ops;
    int nvm_on;
    int nvm_file_active;
    pn_nvm_image_t nvm;
    /* User config captured before any NVM load. Injected ops restore
     * this, then apply their own image, so a file load cannot win. */
    int nvm_base_ready;
    char nvm_base_name[PN_STATION_NAME_MAX + 1];
    uint32_t nvm_base_ip;
    uint32_t nvm_base_mask;
    uint32_t nvm_base_gw;
    char nvm_base_im1f[PN_IM1_FUNC_LEN];
    char nvm_base_im1l[PN_IM1_LOC_LEN];
    char nvm_base_im2[PN_IM2_DATE_LEN];
    char nvm_base_im3[PN_IM3_DESC_LEN];
    uint8_t nvm_base_im4[PN_IM4_SIG_LEN];

    pn_os_apply_ip_fn os_ip_fn;
    void *os_ip_ctx;
};

uint64_t pn_now_ns(void);
#define PN_HAVE_ETH_OPEN_WITH 1
typedef struct pn_eth_sys {
    int (*open_raw)(void *ctx);
    int (*get_ifindex)(void *ctx, int fd, const char *iface, int *ifindex);
    int (*get_hwaddr)(void *ctx, int fd, const char *iface, uint16_t *sa_family,
                      uint8_t mac[6]);
    int (*bind_raw)(void *ctx, int fd, int ifindex);
    int (*set_nonblock)(void *ctx, int fd);
    void (*close_fd)(void *ctx, int fd);
    void *ctx;
} pn_eth_sys_t;
int pn_eth_open_with(pn_stack_t *s, const pn_eth_sys_t *sys);
int pn_eth_open(pn_stack_t *s);
void pn_eth_close(pn_stack_t *s);
int pn_eth_send(pn_stack_t *s, const uint8_t *frame, size_t len);
int pn_eth_recv(pn_stack_t *s, uint8_t *frame, size_t cap);

size_t pn_eth_build(uint8_t *out, size_t cap, const uint8_t dst[6],
                    const uint8_t src[6], uint16_t ethertype,
                    const uint8_t *payload, size_t plen);
/* tci == 0: same bytes as pn_eth_build. Otherwise 802.1Q (TPID 0x8100,
 * TCI, then ethertype). TCI is PCP(15..13) | DEI(12) | VID(11..0).
 * RTC1 and alarms always pass a non-zero fixed TCI. */
size_t pn_eth_build_vlan(uint8_t *out, size_t cap, const uint8_t dst[6],
                         const uint8_t src[6], uint16_t tci, uint16_t ethertype,
                         const uint8_t *payload, size_t plen);
int pn_eth_parse(const uint8_t *frame, size_t len, const uint8_t **payload,
                 size_t *plen, uint16_t *ethertype, const uint8_t **dst,
                 const uint8_t **src);

void pn_dcp_on_frame(pn_stack_t *s, const uint8_t *dst, const uint8_t *src,
                     const uint8_t *payload, size_t plen);
int pn_dcp_verify_set(const pn_stack_t *s, const uint8_t *payload, size_t plen);
void pn_dcp_send_hello(pn_stack_t *s);
void pn_dcp_poll(pn_stack_t *s);
/* PROFINET/DNS NameOfStation: labels 1–63, total ≤240, [a-z0-9-], no
 * leading/trailing '-', not IPv4-like, not reserved port-xyz. */
int pn_dcp_name_ok(const uint8_t *name, size_t n);

void pn_lldp_send(pn_stack_t *s);

void pn_rt_on_frame(pn_stack_t *s, const uint8_t *src, const uint8_t *payload, size_t plen);
void pn_rt_send_if_due(pn_stack_t *s);
/* RTC1 TX is always one 802.1Q tag, so the minimum C_SDU is 36
 * (18 + FrameID(2) + 36 + APDU(4) = 60 without FCS). The untagged
 * 40-octet rule is not applied. Zero padding is inserted before
 * APDUStatus. Other frame types are unchanged. Returns 0 when the
 * pad does not fit in cap. */
size_t pn_rtc1_pad_min_csdu(uint8_t *frame, size_t len, size_t cap);
void pn_ar_abort(pn_stack_t *s, const char *why);
void pn_ar_watchdog(pn_stack_t *s);

int pn_rpc_handle(pn_stack_t *s, const uint8_t *pdu, size_t len, uint8_t *resp,
                  size_t cap, size_t *out_len, uint32_t src_ip);
void pn_rpc_poll(pn_stack_t *s);

void pn_snmp_poll(pn_stack_t *s);
int pn_snmp_handle(pn_stack_t *s, const uint8_t *req, size_t len, uint8_t *resp,
                   size_t cap, size_t *out_len);
int pn_udp_open(uint16_t port);

/* Plugged modules from the device GSDML (DAP interface 0x8000, IO slot 1).
 * Returns 0 when that slot or subslot is not plugged. */
int pn_real_mod_ident(uint16_t slot, uint32_t *mod_ident);
int pn_real_sub_find(uint16_t slot, uint16_t subslot, uint32_t *sub_ident,
                     int *is_io);

int pn_record_read(pn_stack_t *s, uint16_t slot, uint16_t subslot,
                   uint16_t index, uint8_t *out, size_t cap, size_t *out_len);
int pn_record_write(pn_stack_t *s, uint16_t slot, uint16_t subslot,
                    uint16_t index, const uint8_t *data, size_t len);

/* Fixed names, split like p-net PF_FILENAME_IP / PF_FILENAME_IM.
 * On-disk record is little-endian and packed:
 *   magic[4] "PNIP" or "PNIM"
 *   version u16  (PN_NVM_FILE_VERSION)
 *   length  u32  payload bytes
 *   payload[length]
 *   crc32   u32  IEEE CRC-32 of every preceding byte
 * IP payload: present u32, station_name[PN_STATION_NAME_MAX+1],
 * ip/netmask/gateway u32 host order.
 * IM payload: I&M1 function, I&M1 location, I&M2, I&M3, I&M4.
 * A short, wrong-magic, wrong-version, wrong-length, or bad-CRC file is
 * ignored. The stack keeps the config value and emits LOG_WARN. */
#define PN_NVM_FILE_IP       "pn-ip.bin"
#define PN_NVM_FILE_IM       "pn-im.bin"
#define PN_NVM_FILE_VERSION  1u
#define PN_NVM_FILE_HDR_LEN  10u
#define PN_NVM_IP_PAYLOAD_LEN (4u + PN_STATION_NAME_MAX + 1u + 12u)
#define PN_NVM_IM_PAYLOAD_LEN                                                  \
    (PN_IM1_FUNC_LEN + PN_IM1_LOC_LEN + PN_IM2_DATE_LEN + PN_IM3_DESC_LEN +    \
     PN_IM4_SIG_LEN)

/* Delete each previous default gateway, then add new_gw when it is not 0.
 * ioctl_rt returns 0 or a negative errno. SIOCDELRT -ESRCH/-ENOENT and
 * SIOCADDRT -EEXIST are success. Gateways are host order. */
int pn_os_install_default_route(const char *iface, const uint32_t *prev,
                                int nprev, uint32_t new_gw,
                                int (*ioctl_rt)(void *ctx, unsigned long req,
                                                uint32_t gw_host),
                                void *ctx);
/* Parse /proc/net/route text. Writes up to cap host-order default
 * gateways for iface. Returns the count. -E2BIG means more than cap
 * exist and gws holds the first cap. Other negatives are errno. */
int pn_os_parse_proc_routes(const char *text, const char *iface,
                            uint32_t *gws, int cap);

/* DCP Set committed a NameOfStation or IP suite. permanent is BlockQualifier
 * bit 0. Temporary clears the stored field (p-net pf_cmina_dcp_set_ind). */
void pn_nvm_after_name(pn_stack_t *s, int permanent);
void pn_nvm_after_ip(pn_stack_t *s, int permanent);
void pn_nvm_after_im(pn_stack_t *s);
/* clear_comm / clear_im match ResetToFactory modes. Both set erases the
 * store. One side drops only that part. */
void pn_nvm_after_reset(pn_stack_t *s, int clear_comm, int clear_im);
/* apply_os_ip gate. Hook if installed, otherwise ioctl on a real iface. */
void pn_os_apply_configured_ip(pn_stack_t *s);
int pn_os_apply_ip_default(const char *iface, uint32_t ip, uint32_t netmask,
                           uint32_t gateway);

int pn_alarm_send_dummy(pn_stack_t *s, uint16_t frame_id);
/* After Connect parse: default endpoint/timer when AlarmCRBlockReq was
 * absent, and reset both RTA sequence counters. */
void pn_alarm_arm(pn_ar_t *ar);
void pn_alarm_on_frame(pn_stack_t *s, const uint8_t *payload, size_t plen);
void pn_alarm_poll(pn_stack_t *s);
/* ERR-RTA-PDU on the low alarm channel. code2 is RTA protocol ErrorCode2.
 * Called from pn_ar_abort while the AR fields are still intact. */
void pn_alarm_send_err(pn_stack_t *s, uint8_t code2);

int pn_sec_hmac(const pn_stack_t *s, const uint8_t *data, size_t len,
                uint8_t mac[PN_HMAC_LEN]);
int pn_sec_ok(const pn_stack_t *s, const uint8_t *data, size_t len,
              const uint8_t mac[PN_HMAC_LEN]);

#endif /* PN_INTERNAL_H */
