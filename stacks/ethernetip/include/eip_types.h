#ifndef EIP_TYPES_H
#define EIP_TYPES_H

#include <stddef.h>
#include <stdint.h>

/*
 * EtherNet/IP Device (+ optional Originator) stack capacity.
 * Tuned for many sensors / large process images — raise further via config
 * sizes, not hard-coded point tables in the adapter.
 */

#define EIP_TCP_PORT_DEFAULT     44818
#define EIP_UDP_IO_PORT_DEFAULT  2222
#define EIP_SECURE_PORT_DEFAULT  2221 /* TLS-PSK port of the repository profile. Not ODVA CIP Security. */

#define EIP_ENCAP_HDR_SIZE       24
#define EIP_CPF_ITEM_HDR         4
#define EIP_FRAME_MAX            65536
#define EIP_TCP_BUF_MAX          8192
/* Vol 2 encapsulation data length maximum. The TCP receive buffer holds
 * one maximum PDU. EIP_TCP_BUF_MAX stays the size of ordinary reply
 * scratch buffers; it is not the legal message limit. */
#define EIP_ENCAP_LEN_MAX        65511u
#define EIP_TCP_RX_MAX           (EIP_ENCAP_HDR_SIZE + EIP_ENCAP_LEN_MAX)

/* High-capacity defaults for multi-sensor deployments */
#define EIP_ASSEMBLY_INSTANCES_MAX  64
#define EIP_ASSEMBLY_SIZE_MAX       2048
#define EIP_CLASS1_CONN_MAX         32
#define EIP_CLASS3_SESSIONS_MAX     64
#define EIP_TCP_CLIENTS_MAX         32
#define EIP_TLS_CLIENTS_MAX         16
#define EIP_TAG_NAME_MAX            128
#define EIP_PRODUCT_NAME_MAX        32
#define EIP_PATH_MAX                64
#define EIP_EXPLICIT_DATA_MAX       504
#define EIP_PSK_LEN                 32
#define EIP_HMAC_LEN                32

/* security_class values for the repository profile (see eip_sec.h).
 * Not ODVA CIP Security. The config key name stays security_class. */
#define EIP_SECURITY_CLASS_0  0 /* profile off / lab */
#define EIP_SECURITY_CLASS_1  1 /* HMAC integrity */
#define EIP_SECURITY_CLASS_2  2 /* HMAC + TLS-PSK port */

/* Encapsulation commands (LE on wire) */
#define EIP_CMD_NOP                 0x0000
#define EIP_CMD_LISTSERVICES        0x0004
#define EIP_CMD_LISTIDENTITY        0x0063
#define EIP_CMD_LISTINTERFACES      0x0064
#define EIP_CMD_REGISTERSESSION     0x0065
#define EIP_CMD_UNREGISTERSESSION   0x0066
#define EIP_CMD_SENDRRDATA          0x006F
#define EIP_CMD_SENDUNITDATA        0x0070

/* Encapsulation status (Vol 2) */
#define EIP_ENCAP_STATUS_SUCCESS          0x0000
#define EIP_ENCAP_STATUS_INVALID_CMD      0x0001
#define EIP_ENCAP_STATUS_INCORRECT_DATA   0x0003 /* incorrectly formed data */
#define EIP_ENCAP_STATUS_INVALID_SESSION  0x0064
#define EIP_ENCAP_STATUS_INVALID_LENGTH   0x0065
#define EIP_ENCAP_STATUS_UNSUPPORTED_REV  0x0069 /* RegisterSession protocol version != 1 */

/* CPF item types */
#define EIP_ITEM_NULL_ADDR          0x0000
#define EIP_ITEM_CONNECTED_ADDR     0x00A1
#define EIP_ITEM_SEQ_ADDR           0x8002
#define EIP_ITEM_UNCONNECTED_DATA   0x00B2
#define EIP_ITEM_CONNECTED_DATA     0x00B1
#define EIP_ITEM_SOCKADDR_OT        0x8000
#define EIP_ITEM_SOCKADDR_TO        0x8001

/* CIP services */
#define CIP_SVC_GET_ATTR_ALL        0x01
#define CIP_SVC_RESET               0x05
#define CIP_SVC_GET_ATTR_SINGLE     0x0E
#define CIP_SVC_SET_ATTR_SINGLE     0x10
#define CIP_SVC_READ_TAG            0x4C /* Logix Read Tag (vendor service) */
#define CIP_SVC_WRITE_TAG           0x4D /* Logix Write Tag (vendor service) */
#define CIP_SVC_FORWARD_CLOSE       0x4E
#define CIP_SVC_UNCONNECTED_SEND    0x52
#define CIP_SVC_FORWARD_OPEN        0x54
#define CIP_SVC_LARGE_FORWARD_OPEN  0x5B
#define CIP_SVC_REPLY               0x80

/* CIP status */
#define CIP_STATUS_SUCCESS          0x00
#define CIP_STATUS_CONN_FAILURE     0x01
#define CIP_STATUS_PATH_DEST        0x05
#define CIP_STATUS_PATH_SEGMENT     0x04
#define CIP_STATUS_SERVICE_NSUP     0x08
#define CIP_STATUS_ATTR_NSUP        0x14
#define CIP_STATUS_NOT_SETTABLE     0x0E /* Attribute not settable */
#define CIP_STATUS_ATTR_READONLY    0x0A
#define CIP_STATUS_INVALID_PARAM    0x20
#define CIP_STATUS_RESOURCE         0x02
#define CIP_EXT_CONN_IN_USE         0x0100
#define CIP_EXT_TRANSPORT_TRIGGER   0x0103 /* class/trigger combination not supported */
#define CIP_EXT_OWNERSHIP_CONFLICT  0x0106 /* second Exclusive Owner of the output */
#define CIP_EXT_CONN_NOT_FOUND      0x0107 /* Forward Close: target connection not found */
#define CIP_EXT_CONN_SIZE           0x0109
#define CIP_EXT_RPI_NOT_ACCEPTABLE  0x0112 /* RPI too short; additional status carries the minimum */
#define CIP_EXT_OUT_OF_CONNECTIONS  0x0113
#define CIP_EXT_EKEY_VENDOR_PRODUCT 0x0114 /* electronic key vendor ID or product code */
#define CIP_EXT_EKEY_DEVICE_TYPE    0x0115 /* electronic key device type */
#define CIP_EXT_EKEY_REVISION       0x0116 /* electronic key revision */
#define CIP_EXT_INVALID_APP_PATH         0x0117 /* produced/consumed application path */
#define CIP_EXT_NON_LISTEN_ONLY_NOT_OPEN 0x0119 /* Listen Only with no multicast producer */
#define CIP_EXT_INVALID_O2T_TYPE         0x0123 /* O->T connection type multicast or reserved */
#define CIP_EXT_INVALID_T2O_TYPE         0x0124 /* T->O connection type invalid for conn kind */
#define CIP_EXT_CONFIG_DATA_SIZE         0x0126 /* data segment word count vs config assembly */
#define CIP_EXT_INVALID_O2T_SIZE         0x0127 /* O->T size mismatch (e.g. heartbeat != 2) */
#define CIP_EXT_INVALID_T2O_SIZE         0x0128 /* T->O size mismatch */
#define CIP_EXT_NULL_FO_NOT_SUPPORTED    0x0132 /* Null Forward Open not supported */
#define CIP_EXT_TIMEOUT_MULTIPLIER       0x0133 /* timeout multiplier 8..255 is reserved */
#define CIP_EXT_MCAST_FV_MISMATCH        0x0135 /* multicast share Fixed/Var mismatch */
#define CIP_EXT_MCAST_PRIO_MISMATCH      0x0136 /* multicast share Priority mismatch */
#define CIP_EXT_MCAST_CLASS_MISMATCH     0x0137 /* multicast share Transport class mismatch */
#define CIP_EXT_MCAST_TRIGGER_MISMATCH   0x0138 /* multicast share Trigger mismatch */
#define CIP_EXT_PARAM_ERROR         0x0205 /* parameter error in unconnected request */
#define CIP_EXT_NO_BUFFER           0x0301
#define CIP_EXT_INVALID_SEGMENT     0x0315 /* invalid segment in connection path */

/* Standard objects */
#define CIP_CLASS_IDENTITY          0x01
#define CIP_CLASS_MSG_ROUTER        0x02
#define CIP_CLASS_ASSEMBLY          0x04
#define CIP_CLASS_CONN_MANAGER      0x06
#define CIP_CLASS_QOS               0x48
#define CIP_CLASS_EIP_SECURITY      0x5E
#define CIP_CLASS_PORT              0xF4
#define CIP_CLASS_TCPIP             0xF5
#define CIP_CLASS_ETHERNET_LINK     0xF6
#define CIP_CLASS_LLDP_MGMT         0x109
#define CIP_CLASS_LLDP_DATA_TABLE   0x10A

#define CIP_STATUS_PRIVILEGE        0x0F

/* QoS defaults (EtherNet/IP Vol 2). Attribute numbers:
 * 1 = 802.1Q Tag Enable, 2 = PTP Event, 3 = PTP General,
 * 4 = Urgent, 5 = Scheduled, 6 = High, 7 = Low, 8 = Explicit. */
#define EIP_DSCP_PTP_EVENT          59   /* 0x3B */
#define EIP_DSCP_PTP_GENERAL        47   /* 0x2F */
#define EIP_DSCP_EXPLICIT           0x1B /* 27 — ListIdentity / UCMM */
#define EIP_DSCP_SCHEDULED          0x2F /* 47 — Class1 scheduled */
#define EIP_DSCP_HIGH               0x2B /* 43 */
#define EIP_DSCP_LOW                0x1F /* 31 */
#define EIP_DSCP_URGENT             0x37 /* 55 */

/* Real-time poll budgets (keep poll_cycle within ~8ms daemon cycle) */
#define EIP_POLL_TCP_BUDGET         8
#define EIP_POLL_UDP_BUDGET         64
#define EIP_POLL_TLS_BUDGET         4

/* TCP DoS limits (lab-overridable via protocol_params) */
#define EIP_IDLE_TIMEOUT_MS_DEFAULT 120000 /* TCP/IP attr 13 default, 120 s */
#define EIP_MAX_CONN_PER_IP_DEFAULT 4

/* Class1 watchdog: close if no O->T for 4*RPI*2^timeout_multiplier (CIP) */
#define EIP_CLASS1_TIMEOUT_MULT_DEFAULT 4

/* Common assembly instance numbers (Rockwell-style defaults, configurable) */
#define EIP_ASM_CONFIG_DEFAULT      100
#define EIP_ASM_OUTPUT_DEFAULT      101 /* O->T consumed by adapter */
#define EIP_ASM_INPUT_DEFAULT       150 /* T->O produced by adapter */
#define EIP_HB_INPUT_ONLY           152 /* 0x98 heartbeat connection point */
#define EIP_HB_LISTEN_ONLY          153 /* 0x99 heartbeat connection point */

typedef enum {
    EIP_ROLE_ADAPTER = 0,    /* target / server — primary for sensors */
    EIP_ROLE_ORIGINATOR = 1  /* client / scanner — explicit + optional Class1 */
} eip_role_t;

#endif /* EIP_TYPES_H */
