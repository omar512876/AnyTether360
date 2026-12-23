// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 RNDIS core implementation. See rndis.h for provenance.
#include "rndis.h"
#include <string.h>

void rndis_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

uint32_t rndis_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void rndis_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

uint16_t rndis_get_le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t build_header(uint8_t *buf, uint32_t cap, uint32_t type,
			     uint32_t total_len, uint32_t request_id)
{
	if (!buf || cap < total_len)
		return 0;
	memset(buf, 0, total_len);
	rndis_put_le32(buf + 0, type);
	rndis_put_le32(buf + 4, total_len);
	rndis_put_le32(buf + 8, request_id);
	return total_len;
}

uint32_t rndis_build_initialize(uint8_t *buf, uint32_t cap,
				uint32_t request_id,
				uint32_t max_transfer_size)
{
	if (!build_header(buf, cap, RNDIS_MSG_INITIALIZE, 24, request_id))
		return 0;
	rndis_put_le32(buf + 12, 1); /* MajorVersion 1 */
	rndis_put_le32(buf + 16, 0); /* MinorVersion 0 */
	rndis_put_le32(buf + 20, max_transfer_size);
	return 24;
}

uint32_t rndis_build_query(uint8_t *buf, uint32_t cap, uint32_t request_id,
			   uint32_t oid)
{
	/* struct rndis_query: type,len,req,oid,info_len,info_offset,handle */
	if (!build_header(buf, cap, RNDIS_MSG_QUERY, 28, request_id))
		return 0;
	rndis_put_le32(buf + 12, oid);
	rndis_put_le32(buf + 16, 0); /* InformationBufferLength: no input */
	rndis_put_le32(buf + 20, 20); /* offset: 28 - 8, as Linux sends */
	rndis_put_le32(buf + 24, 0); /* DeviceVcHandle */
	return 28;
}

uint32_t rndis_build_set_u32(uint8_t *buf, uint32_t cap, uint32_t request_id,
			     uint32_t oid, uint32_t value)
{
	/* struct rndis_set + 4-byte value at offset 28 (= 8 + 20). */
	if (!build_header(buf, cap, RNDIS_MSG_SET, 32, request_id))
		return 0;
	rndis_put_le32(buf + 12, oid);
	rndis_put_le32(buf + 16, 4); /* InformationBufferLength */
	rndis_put_le32(buf + 20, 20); /* InformationBufferOffset */
	rndis_put_le32(buf + 24, 0); /* DeviceVcHandle */
	rndis_put_le32(buf + 28, value);
	return 32;
}

uint32_t rndis_build_keepalive(uint8_t *buf, uint32_t cap,
			       uint32_t request_id)
{
	return build_header(buf, cap, RNDIS_MSG_KEEPALIVE, 12, request_id);
}

uint32_t rndis_build_keepalive_complete(uint8_t *buf, uint32_t cap,
					uint32_t request_id, uint32_t status)
{
	if (!build_header(buf, cap,
			  RNDIS_MSG_KEEPALIVE | RNDIS_MSG_COMPLETION, 16,
			  request_id))
		return 0;
	rndis_put_le32(buf + 12, status);
	return 16;
}

uint32_t rndis_build_halt(uint8_t *buf, uint32_t cap, uint32_t request_id)
{
	return build_header(buf, cap, RNDIS_MSG_HALT, 12, request_id);
}

bool rndis_parse_control_header(const uint8_t *buf, uint32_t len,
				RndisControlHeader *out)
{
	if (!buf || !out || len < 8)
		return false;
	uint32_t msg_len = rndis_get_le32(buf + 4);
	/* Never trust a length past what actually arrived. Some gadgets
	 * pad the control response; msg_len < len is fine, > len is not. */
	if (msg_len < 8 || msg_len > len)
		return false;
	out->msg_type = rndis_get_le32(buf + 0);
	out->msg_len = msg_len;
	out->request_id = msg_len >= 12 ? rndis_get_le32(buf + 8) : 0;
	out->status = msg_len >= 16 ? rndis_get_le32(buf + 12) : 0;
	return true;
}

bool rndis_parse_initialize_complete(const uint8_t *buf, uint32_t len,
				     uint32_t expect_request_id,
				     RndisInitializeComplete *out)
{
	RndisControlHeader h;
	if (!out || !rndis_parse_control_header(buf, len, &h))
		return false;
	if (h.msg_type != (RNDIS_MSG_INITIALIZE | RNDIS_MSG_COMPLETION) ||
	    h.request_id != expect_request_id || h.msg_len < 52)
		return false;
	out->status = h.status;
	out->major_version = rndis_get_le32(buf + 16);
	out->minor_version = rndis_get_le32(buf + 20);
	out->device_flags = rndis_get_le32(buf + 24);
	out->medium = rndis_get_le32(buf + 28);
	out->max_packets_per_message = rndis_get_le32(buf + 32);
	out->max_transfer_size = rndis_get_le32(buf + 36);
	out->packet_alignment_factor = rndis_get_le32(buf + 40);
	return true;
}

bool rndis_parse_query_complete(const uint8_t *buf, uint32_t len,
				uint32_t expect_request_id, uint32_t *status,
				const uint8_t **info, uint32_t *info_len)
{
	RndisControlHeader h;
	if (!status || !info || !info_len ||
	    !rndis_parse_control_header(buf, len, &h))
		return false;
	if (h.msg_type != (RNDIS_MSG_QUERY | RNDIS_MSG_COMPLETION) ||
	    h.request_id != expect_request_id || h.msg_len < 24)
		return false;
	uint32_t ilen = rndis_get_le32(buf + 16);
	uint32_t ioff = rndis_get_le32(buf + 20); /* relative to byte 8 */
	*status = h.status;
	*info = NULL;
	*info_len = 0;
	if (h.status != RNDIS_STATUS_SUCCESS)
		return true; /* well-formed failure; caller checks status */
	/* Bounds: 8 + ioff + ilen must fit inside msg_len (<= received). */
	if (ioff > h.msg_len || ilen > h.msg_len ||
	    8u + ioff > h.msg_len || ilen > h.msg_len - 8u - ioff)
		return false;
	*info = buf + 8 + ioff;
	*info_len = ilen;
	return true;
}

bool rndis_parse_status_complete(const uint8_t *buf, uint32_t len,
				 uint32_t expect_type,
				 uint32_t expect_request_id,
				 uint32_t *status)
{
	RndisControlHeader h;
	if (!status || !rndis_parse_control_header(buf, len, &h))
		return false;
	if (h.msg_type != (expect_type | RNDIS_MSG_COMPLETION) ||
	    h.request_id != expect_request_id || h.msg_len < 16)
		return false;
	*status = h.status;
	return true;
}

bool rndis_parse_indicate_status(const uint8_t *buf, uint32_t len,
				 uint32_t *status)
{
	RndisControlHeader h;
	if (!status || !rndis_parse_control_header(buf, len, &h))
		return false;
	if (h.msg_type != RNDIS_MSG_INDICATE_STATUS || h.msg_len < 16)
		return false;
	/* INDICATE has no RequestId: Status is at offset 8. */
	*status = rndis_get_le32(buf + 8);
	return true;
}

uint32_t rndis_wrap_packet(uint8_t *buf, uint32_t cap, const uint8_t *eth,
			   uint32_t eth_len, uint32_t pad_multiple)
{
	if (!buf || !eth || eth_len == 0)
		return 0;
	uint32_t total = RNDIS_PACKET_HEADER_BYTES + eth_len;
	uint32_t padded = total;
	/* Power-of-two pad (512 on the wire path) via mask: the
	 * modulo compiles to a divwu per frame on PPC. Exact for
	 * every pad_multiple; non-powers keep the modulo. */
	if (pad_multiple > 1 &&
	    ((pad_multiple & (pad_multiple - 1)) == 0 ?
		     (total & (pad_multiple - 1)) == 0 :
		     (total % pad_multiple) == 0))
		padded = total + 1; /* avoid a zero-length packet */
	if (cap < padded)
		return 0;
	memset(buf, 0, RNDIS_PACKET_HEADER_BYTES);
	rndis_put_le32(buf + 0, RNDIS_MSG_PACKET);
	rndis_put_le32(buf + 4, padded); /* MessageLength incl. pad */
	rndis_put_le32(buf + 8, 36); /* DataOffset: 44 - 8 */
	rndis_put_le32(buf + 12, eth_len); /* DataLength */
	/* OOB / per-packet info / VC handle / reserved: zero. */
	memcpy(buf + RNDIS_PACKET_HEADER_BYTES, eth, eth_len);
	if (padded > total)
		buf[total] = 0;
	return padded;
}

bool rndis_next_packet(const uint8_t *buf, uint32_t len, uint32_t *offset,
		       const uint8_t **eth, uint32_t *eth_len)
{
	if (!buf || !offset || !eth || !eth_len)
		return false;
	uint32_t off = *offset;
	if (off >= len)
		return false;
	/* A short tail (< header) is malformed, not a frame. */
	if (len - off < RNDIS_PACKET_HEADER_BYTES)
		return false;
	const uint8_t *m = buf + off;
	if (rndis_get_le32(m + 0) != RNDIS_MSG_PACKET)
		return false;
	uint32_t msg_len = rndis_get_le32(m + 4);
	uint32_t data_off = rndis_get_le32(m + 8); /* relative to byte 8 */
	uint32_t data_len = rndis_get_le32(m + 12);
	if (msg_len < RNDIS_PACKET_HEADER_BYTES || msg_len > len - off)
		return false;
	if (data_off > msg_len || data_len > msg_len ||
	    8u + data_off > msg_len || data_len > msg_len - 8u - data_off)
		return false;
	*eth = m + 8 + data_off;
	*eth_len = data_len;
	*offset = off + msg_len;
	return true;
}

bool rndis_is_control_class(uint8_t cls, uint8_t subclass, uint8_t protocol)
{
	if (cls == 0xE0 && subclass == 0x01 && protocol == 0x03)
		return true; /* newer Android / Samsung */
	if (cls == 0x02 && subclass == 0x02 && protocol == 0xFF)
		return true; /* older Android */
	if (cls == 0xEF && subclass == 0x04 && protocol == 0x01)
		return true; /* misc-class RNDIS */
	return false;
}

/* One interface's endpoints while walking. */
typedef struct {
	bool present;
	uint8_t number, alt, cls, subclass, protocol;
	uint8_t int_in;
	uint16_t int_in_mp;
	uint8_t bulk_in, bulk_out;
	uint16_t bulk_in_mp, bulk_out_mp;
} IfaceInfo;

#define MAX_IFACES 16

bool rndis_parse_config_descriptor(const uint8_t *buf, uint32_t len,
				   RndisLayout *out)
{
	if (!buf || !out)
		return false;
	memset(out, 0, sizeof *out);
	if (len < 9 || buf[0] < 9 || buf[1] != 0x02 /* CONFIGURATION */)
		return false;
	uint32_t total = rndis_get_le16(buf + 2);
	if (total > len)
		total = len; /* truncated capture: walk what we have */
	out->config_value = buf[5];
	out->num_interfaces = buf[4];

	IfaceInfo ifaces[MAX_IFACES];
	memset(ifaces, 0, sizeof ifaces);
	uint32_t n_ifaces = 0;
	int32_t cur = -1;
	int32_t union_data_iface = -1; /* from CDC union functional desc */

	uint32_t off = buf[0];
	while (off + 2 <= total) {
		uint8_t dlen = buf[off];
		uint8_t dtype = buf[off + 1];
		if (dlen < 2 || off + dlen > total)
			break; /* malformed tail: stop, keep what parsed */
		const uint8_t *d = buf + off;
		if (dtype == 0x04 && dlen >= 9) { /* INTERFACE */
			if (n_ifaces < MAX_IFACES) {
				cur = (int32_t)n_ifaces++;
				IfaceInfo *f = &ifaces[cur];
				f->present = true;
				f->number = d[2];
				f->alt = d[3];
				f->cls = d[5];
				f->subclass = d[6];
				f->protocol = d[7];
			} else {
				cur = -1;
			}
		} else if (dtype == 0x05 && dlen >= 7 && cur >= 0) {
			/* ENDPOINT */
			IfaceInfo *f = &ifaces[cur];
			uint8_t addr = d[2];
			uint8_t attr = d[3] & 0x03;
			uint16_t mp = (uint16_t)(rndis_get_le16(d + 4) &
						 0x07FF);
			if (attr == 3 && (addr & 0x80)) { /* interrupt IN */
				if (!f->int_in) {
					f->int_in = addr;
					f->int_in_mp = mp;
				}
			} else if (attr == 2 && (addr & 0x80)) { /* bulk IN */
				if (!f->bulk_in) {
					f->bulk_in = addr;
					f->bulk_in_mp = mp;
				}
			} else if (attr == 2 && !(addr & 0x80)) { /* bulk OUT */
				if (!f->bulk_out) {
					f->bulk_out = addr;
					f->bulk_out_mp = mp;
				}
			}
		} else if (dtype == 0x24 && dlen >= 5 && d[2] == 0x06) {
			/* CDC Union functional: master, slave0, ... */
			union_data_iface = d[4];
		}
		off += dlen;
	}

	/* Find control interface: RNDIS class, alt 0 preferred. */
	int32_t ctrl = -1;
	for (uint32_t i = 0; i < n_ifaces; i++) {
		if (!ifaces[i].present)
			continue;
		if (rndis_is_control_class(ifaces[i].cls, ifaces[i].subclass,
					   ifaces[i].protocol)) {
			ctrl = (int32_t)i;
			if (ifaces[i].alt == 0)
				break;
		}
	}
	if (ctrl < 0)
		return false;

	/* Data interface: union slave, else next 0A/00/00 with bulk pair,
	 * else any later interface with a bulk pair. */
	int32_t data = -1;
	for (uint32_t i = 0; i < n_ifaces && data < 0; i++) {
		if ((int32_t)i == ctrl || !ifaces[i].present)
			continue;
		if (union_data_iface >= 0 &&
		    ifaces[i].number == (uint8_t)union_data_iface &&
		    ifaces[i].bulk_in && ifaces[i].bulk_out)
			data = (int32_t)i;
	}
	for (uint32_t i = 0; i < n_ifaces && data < 0; i++) {
		if ((int32_t)i == ctrl || !ifaces[i].present)
			continue;
		if (ifaces[i].cls == 0x0A && ifaces[i].bulk_in &&
		    ifaces[i].bulk_out)
			data = (int32_t)i;
	}
	for (uint32_t i = 0; i < n_ifaces && data < 0; i++) {
		if ((int32_t)i == ctrl || !ifaces[i].present)
			continue;
		if (ifaces[i].bulk_in && ifaces[i].bulk_out)
			data = (int32_t)i;
	}
	if (data < 0)
		return false;

	out->found = true;
	out->control_interface = ifaces[ctrl].number;
	out->data_interface = ifaces[data].number;
	out->control_class = ifaces[ctrl].cls;
	out->control_subclass = ifaces[ctrl].subclass;
	out->control_protocol = ifaces[ctrl].protocol;
	out->interrupt_in_addr = ifaces[ctrl].int_in;
	out->interrupt_in_maxpacket = ifaces[ctrl].int_in_mp;
	out->bulk_in_addr = ifaces[data].bulk_in;
	out->bulk_in_maxpacket = ifaces[data].bulk_in_mp;
	out->bulk_out_addr = ifaces[data].bulk_out;
	out->bulk_out_maxpacket = ifaces[data].bulk_out_mp;
	return true;
}
