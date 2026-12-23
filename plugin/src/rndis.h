// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 portable RNDIS core (clean-room from the RNDIS protocol
// facts and the observable behaviour of Linux rndis_host; no code copied
// from NetUsb360/CUsbEnet or Linux). Plain C99, no allocation, no libc
// beyond <string.h>/<stdint.h> so host tests and the Xbox plugin share it.
//
// Wire format reminder: every RNDIS field is LITTLE-ENDIAN. The Xbox 360
// PPC is big-endian, so all encode/decode below is explicit byte work --
// never cast a wire buffer to a struct.
#ifndef ANYTETHER_RNDIS_H
#define ANYTETHER_RNDIS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RNDIS message types (REMOTE_NDIS_*_MSG). Completions set bit 31. */
enum {
	RNDIS_MSG_PACKET = 0x00000001u,
	RNDIS_MSG_INITIALIZE = 0x00000002u,
	RNDIS_MSG_HALT = 0x00000003u,
	RNDIS_MSG_QUERY = 0x00000004u,
	RNDIS_MSG_SET = 0x00000005u,
	RNDIS_MSG_RESET = 0x00000006u,
	RNDIS_MSG_INDICATE_STATUS = 0x00000007u,
	RNDIS_MSG_KEEPALIVE = 0x00000008u,
	RNDIS_MSG_COMPLETION = 0x80000000u
};

/* OIDs used by v1. NOTE: OID_802_3_PERMANENT_ADDRESS is 0x01010101;
 * 0x01010102 is OID_802_3_CURRENT_ADDRESS. Linux rndis_host queries the
 * permanent address; we query permanent first and fall back to current. */
enum {
	RNDIS_OID_GEN_CURRENT_PACKET_FILTER = 0x0001010Eu,
	RNDIS_OID_802_3_PERMANENT_ADDRESS = 0x01010101u,
	RNDIS_OID_802_3_CURRENT_ADDRESS = 0x01010102u
};

/* NDIS packet-filter bits (OID_GEN_CURRENT_PACKET_FILTER value). */
enum {
	RNDIS_FILTER_DIRECTED = 0x00000001u,
	RNDIS_FILTER_MULTICAST = 0x00000002u,
	RNDIS_FILTER_ALL_MULTICAST = 0x00000004u,
	RNDIS_FILTER_BROADCAST = 0x00000008u,
	RNDIS_FILTER_PROMISCUOUS = 0x00000020u,
	/* Linux rndis_host RNDIS_DEFAULT_FILTER = 0x2D. */
	RNDIS_DEFAULT_FILTER = RNDIS_FILTER_DIRECTED | RNDIS_FILTER_BROADCAST |
		RNDIS_FILTER_ALL_MULTICAST | RNDIS_FILTER_PROMISCUOUS
};

enum {
	RNDIS_STATUS_SUCCESS = 0x00000000u,
	RNDIS_PACKET_HEADER_BYTES = 44, /* REMOTE_NDIS_PACKET_MSG header */
	RNDIS_MAX_TRANSFER_OFFER = 0x4000, /* what we offer in INITIALIZE */
	RNDIS_CONTROL_BUFFER_BYTES = 1025 /* Linux CONTROL_BUFFER_SIZE */
};

/* CDC encapsulated-command class requests to the control interface. */
enum {
	RNDIS_CDC_SEND_ENCAPSULATED_COMMAND = 0x00,
	RNDIS_CDC_GET_ENCAPSULATED_RESPONSE = 0x01,
	RNDIS_CDC_NOTIFICATION_RESPONSE_AVAILABLE = 0x01
};

/* ---- explicit little-endian helpers (also used by tests) ---- */
void rndis_put_le32(uint8_t *p, uint32_t v);
uint32_t rndis_get_le32(const uint8_t *p);
void rndis_put_le16(uint8_t *p, uint16_t v);
uint16_t rndis_get_le16(const uint8_t *p);

/* ---- control message builders ----
 * Each returns the message length written, or 0 if cap is too small.
 * Offsets inside messages are relative to byte 8 of the message (after
 * MessageType+MessageLength), matching Linux rndis_host exactly:
 * query/set InformationBufferOffset = 20 (header 28 = 8+20), packet
 * DataOffset = 36 (header 44 = 8+36). */
uint32_t rndis_build_initialize(uint8_t *buf, uint32_t cap,
				uint32_t request_id,
				uint32_t max_transfer_size);
uint32_t rndis_build_query(uint8_t *buf, uint32_t cap, uint32_t request_id,
			   uint32_t oid);
uint32_t rndis_build_set_u32(uint8_t *buf, uint32_t cap, uint32_t request_id,
			     uint32_t oid, uint32_t value);
uint32_t rndis_build_keepalive(uint8_t *buf, uint32_t cap,
			       uint32_t request_id);
uint32_t rndis_build_keepalive_complete(uint8_t *buf, uint32_t cap,
					uint32_t request_id, uint32_t status);
uint32_t rndis_build_halt(uint8_t *buf, uint32_t cap, uint32_t request_id);

/* ---- control message parsing ---- */
typedef struct {
	uint32_t msg_type;
	uint32_t msg_len; /* clamped to the buffer actually received */
	uint32_t request_id; /* 0 if message too short to carry one */
	uint32_t status; /* completions + indicate; 0 otherwise */
} RndisControlHeader;

/* Parse the common header. Returns false if buf is not a plausible
 * RNDIS control message (too short, or msg_len < 8 / > received+slack).
 * A msg_len larger than the received length is rejected, never trusted. */
bool rndis_parse_control_header(const uint8_t *buf, uint32_t len,
				RndisControlHeader *out);

typedef struct {
	uint32_t status;
	uint32_t major_version;
	uint32_t minor_version;
	uint32_t device_flags;
	uint32_t medium; /* 0 = 802.3 */
	uint32_t max_packets_per_message;
	uint32_t max_transfer_size;
	uint32_t packet_alignment_factor;
} RndisInitializeComplete;

bool rndis_parse_initialize_complete(const uint8_t *buf, uint32_t len,
				     uint32_t expect_request_id,
				     RndisInitializeComplete *out);

/* QUERY completion: on success *info points into buf (bounds-checked
 * against both msg_len and the received length). */
bool rndis_parse_query_complete(const uint8_t *buf, uint32_t len,
				uint32_t expect_request_id, uint32_t *status,
				const uint8_t **info, uint32_t *info_len);

/* SET / KEEPALIVE completion status. expect_type is the base type
 * (RNDIS_MSG_SET / RNDIS_MSG_KEEPALIVE). */
bool rndis_parse_status_complete(const uint8_t *buf, uint32_t len,
				 uint32_t expect_type,
				 uint32_t expect_request_id,
				 uint32_t *status);

/* INDICATE_STATUS: status code (e.g. media connect 0x4001000B,
 * media disconnect 0x4001000C). Returns false if not an indication. */
bool rndis_parse_indicate_status(const uint8_t *buf, uint32_t len,
				 uint32_t *status);

/* ---- data path: REMOTE_NDIS_PACKET_MSG wrap/unwrap ---- */
/* Wrap one Ethernet frame. If pad_multiple > 0 and the total length
 * would be an exact multiple of it (the bulk OUT maxpacket), one zero
 * pad byte is appended and counted in MessageLength, so the host never
 * has to send a zero-length packet (Linux rndis_tx_fixup behaviour).
 * Returns total bytes to send, or 0 on error. */
uint32_t rndis_wrap_packet(uint8_t *buf, uint32_t cap, const uint8_t *eth,
			   uint32_t eth_len, uint32_t pad_multiple);

/* Iterate PACKET_MSGs inside one bulk-IN transfer (a transfer may carry
 * several). Start with *offset = 0; each call returns true and sets
 * eth/eth_len to the frame inside buf and advances offset past the
 * message. Returns false at end of transfer or on a malformed message
 * (in which case *offset is left at the bad message for logging). */
bool rndis_next_packet(const uint8_t *buf, uint32_t len, uint32_t *offset,
		       const uint8_t **eth, uint32_t *eth_len);

/* ---- USB descriptor matching ---- */
typedef struct {
	bool found;
	uint8_t control_interface; /* bInterfaceNumber */
	uint8_t data_interface;
	uint8_t control_class, control_subclass, control_protocol;
	uint8_t interrupt_in_addr; /* 0 if none */
	uint16_t interrupt_in_maxpacket;
	uint8_t bulk_in_addr;
	uint16_t bulk_in_maxpacket;
	uint8_t bulk_out_addr;
	uint16_t bulk_out_maxpacket;
	uint8_t config_value; /* bConfigurationValue */
	uint8_t num_interfaces;
} RndisLayout;

/* Is this interface class triple an RNDIS control interface?
 * E0/01/03 (wireless/RNDIS, newer Android), 02/02/FF (older Android
 * CDC-ACM-style), EF/04/01 (misc/RNDIS, seen on some devices). */
bool rndis_is_control_class(uint8_t cls, uint8_t subclass, uint8_t protocol);

/* Walk a configuration descriptor (the full wTotalLength bytes) and
 * locate the RNDIS control interface (class match + interrupt IN
 * endpoint) and its data interface (class 0A/00/00 CDC Data with bulk
 * IN+OUT; the interface after control, or the one named by a CDC union
 * functional descriptor when present). Returns layout.found. Safe on
 * truncated/hostile descriptor bytes: every length is bounds-checked. */
bool rndis_parse_config_descriptor(const uint8_t *buf, uint32_t len,
				   RndisLayout *out);

#endif
