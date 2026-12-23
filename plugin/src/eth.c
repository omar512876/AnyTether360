// SPDX-License-Identifier: GPL-3.0-or-later
#include "eth.h"
#include <string.h>

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}
static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Word-wise ones-complement sum: BE32 words are congruent to
 * their BE16 halves mod 65535, so the result is identical to
 * the byte-pair loop for every input (tests/bench_opt.c
 * selfcheck vs a byte-pair reference, len 0..2048). Still a
 * full recompute, never incremental. */
uint16_t eth_ip_checksum(const uint8_t *data, uint32_t len)
{
	uint64_t acc = 0;
	uint32_t sum;
	if (len >= 2 && ((uintptr_t)data & 3u) == 2u) {
		acc += get_be16(data);
		data += 2;
		len -= 2;
	}
	if (((uintptr_t)data & 1u) == 0u) {
		while (len >= 8) {
			acc += get_be32(data);
			acc += get_be32(data + 4);
			data += 8;
			len -= 8;
		}
		if (len >= 4) {
			acc += get_be32(data);
			data += 4;
			len -= 4;
		}
	}
	while (len >= 2) {
		acc += get_be16(data);
		data += 2;
		len -= 2;
	}
	if (len)
		acc += (uint32_t)data[0] << 8;
	while (acc >> 32)
		acc = (acc & 0xffffffffu) + (uint32_t)(acc >> 32);
	sum = (uint32_t)acc;
	while (sum >> 16)
		sum = (sum & 0xFFFFu) + (sum >> 16);
	return (uint16_t)~sum;
}

static void eth_header(uint8_t *buf, const uint8_t dst[6],
		       const uint8_t src[6], uint16_t ethertype)
{
	memcpy(buf, dst, 6);
	memcpy(buf + 6, src, 6);
	put_be16(buf + 12, ethertype);
}

static const uint8_t BROADCAST_MAC[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

uint32_t eth_build_dhcp(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			uint32_t xid, uint8_t msgtype, uint32_t offered_ip,
			uint32_t server_ip)
{
	/* 14 eth + 20 ip + 8 udp + 236 bootp + 4 cookie + options */
	uint8_t opts[64];
	uint32_t olen = 0;
	opts[olen++] = 53; opts[olen++] = 1; opts[olen++] = msgtype;
	if (msgtype == 3) { /* REQUEST: requested IP + server id */
		opts[olen++] = 50; opts[olen++] = 4;
		put_be32(opts + olen, offered_ip); olen += 4;
		opts[olen++] = 54; opts[olen++] = 4;
		put_be32(opts + olen, server_ip); olen += 4;
	}
	opts[olen++] = 55; opts[olen++] = 4; /* parameter request list */
	opts[olen++] = 1;  /* subnet mask */
	opts[olen++] = 3;  /* router */
	opts[olen++] = 6;  /* DNS */
	opts[olen++] = 51; /* lease time */
	opts[olen++] = 255; /* end */

	uint32_t bootp_len = 236 + 4 + olen;
	uint32_t total = 14 + 20 + 8 + bootp_len;
	if (total < 300)
		total = 300; /* BOOTP minimum-ish, padded with zeros */
	if (!buf || cap < total)
		return 0;
	memset(buf, 0, total);
	eth_header(buf, BROADCAST_MAC, mac, 0x0800);
	uint8_t *ip = buf + 14;
	ip[0] = 0x45;
	put_be16(ip + 2, (uint16_t)(20 + 8 + bootp_len));
	put_be16(ip + 4, (uint16_t)(xid & 0xFFFF)); /* IP id */
	put_be16(ip + 6, 0x4000); /* DF */
	ip[8] = 64; /* TTL */
	ip[9] = 17; /* UDP */
	put_be32(ip + 12, 0); /* src 0.0.0.0 */
	put_be32(ip + 16, 0xFFFFFFFFu);
	put_be16(ip + 10, eth_ip_checksum(ip, 20));
	uint8_t *udp = ip + 20;
	put_be16(udp + 0, 68);
	put_be16(udp + 2, 67);
	put_be16(udp + 4, (uint16_t)(8 + bootp_len));
	/* UDP checksum 0 = unused (legal for IPv4). */
	uint8_t *d = udp + 8;
	d[0] = 1; /* BOOTREQUEST */
	d[1] = 1; /* Ethernet */
	d[2] = 6; /* hlen */
	put_be32(d + 4, xid);
	put_be16(d + 10, 0x8000); /* broadcast flag */
	memcpy(d + 28, mac, 6); /* chaddr */
	put_be32(d + 236, 0x63825363u); /* magic cookie */
	memcpy(d + 240, opts, olen);
	return total;
}

bool eth_parse_dhcp_reply(const uint8_t *frame, uint32_t len,
			  const uint8_t mac[6], uint32_t xid,
			  EthDhcpReply *out)
{
	if (!frame || !out || len < 14 + 20 + 8 + 240)
		return false;
	if (get_be16(frame + 12) != 0x0800)
		return false;
	const uint8_t *ip = frame + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return false;
	uint32_t ihl = (uint32_t)(ip[0] & 0x0F) * 4;
	uint32_t total = get_be16(ip + 2);
	if (ihl < 20 || 14 + ihl + 8 > len || total < ihl + 8 + 240 ||
	    14 + total > len)
		return false;
	const uint8_t *udp = ip + ihl;
	if (get_be16(udp + 4) < 8 + 240 ||
	    get_be16(udp + 4) > total - ihl)
		return false;
	if (get_be16(udp + 0) != 67 || get_be16(udp + 2) != 68)
		return false;
	const uint8_t *d = udp + 8;
	uint32_t dlen = total - ihl - 8;
	if (dlen < 240 || d[0] != 2 /* BOOTREPLY */)
		return false;
	if (get_be32(d + 4) != xid)
		return false;
	if (memcmp(d + 28, mac, 6) != 0)
		return false;
	if (get_be32(d + 236) != 0x63825363u)
		return false;
	memset(out, 0, sizeof *out);
	out->yiaddr = get_be32(d + 16);
	out->server_ip = get_be32(d + 20); /* siaddr fallback */
	uint32_t i = 240;
	while (i < dlen) {
		uint8_t code = d[i++];
		if (code == 255)
			break;
		if (code == 0)
			continue; /* pad */
		if (i >= dlen)
			break;
		uint8_t olen = d[i++];
		if (i + olen > dlen)
			break;
		const uint8_t *v = d + i;
		switch (code) {
		case 53: if (olen >= 1) out->msgtype = v[0]; break;
		case 54: if (olen >= 4) out->server_ip = get_be32(v); break;
		case 3:  if (olen >= 4) out->gateway = get_be32(v); break;
		case 1:  if (olen >= 4) out->mask = get_be32(v); break;
		case 6:  if (olen >= 4) out->dns = get_be32(v); break;
		case 51: if (olen >= 4) out->lease_seconds = get_be32(v); break;
		default: break;
		}
		i += olen;
	}
	if (out->msgtype != 2 && out->msgtype != 5 && out->msgtype != 6)
		return false;
	if (out->msgtype != 6) {
		uint32_t a = out->yiaddr >> 24;
		if (!out->yiaddr || out->yiaddr == 0xffffffffu ||
		    a == 0 || a >= 224 || (out->yiaddr >> 16) == 0xa9feu)
			return false;
		if (out->mask && ((~out->mask + 1u) & ~out->mask) != 0)
			return false;
		if (out->gateway && ((out->gateway >> 24) == 0 ||
		    (out->gateway >> 24) >= 224))
			return false;
		if (out->dns && ((out->dns >> 24) == 0 ||
		    (out->dns >> 24) >= 224))
			return false;
	}
	out->lease_seconds = eth_clamp_lease(out->lease_seconds);
	return true;
}

static uint32_t build_arp(uint8_t *buf, uint32_t cap, const uint8_t dst[6],
			  const uint8_t mac[6], uint16_t opcode,
			  uint32_t src_ip, const uint8_t target_mac[6],
			  uint32_t target_ip)
{
	if (!buf || cap < 42)
		return 0;
	memset(buf, 0, 42);
	eth_header(buf, dst, mac, 0x0806);
	uint8_t *a = buf + 14;
	put_be16(a + 0, 1); /* Ethernet */
	put_be16(a + 2, 0x0800); /* IPv4 */
	a[4] = 6;
	a[5] = 4;
	put_be16(a + 6, opcode);
	memcpy(a + 8, mac, 6);
	put_be32(a + 14, src_ip);
	memcpy(a + 18, target_mac, 6);
	put_be32(a + 24, target_ip);
	return 42;
}

uint32_t eth_build_arp_request(uint8_t *buf, uint32_t cap,
			       const uint8_t mac[6], uint32_t src_ip,
			       uint32_t target_ip)
{
	static const uint8_t zero_mac[6] = { 0, 0, 0, 0, 0, 0 };
	return build_arp(buf, cap, BROADCAST_MAC, mac, 1, src_ip, zero_mac,
			 target_ip);
}

uint32_t eth_build_arp_gratuitous(uint8_t *buf, uint32_t cap,
				  const uint8_t mac[6], uint32_t ip)
{
	return build_arp(buf, cap, BROADCAST_MAC, mac, 1, ip, mac, ip);
}

uint32_t eth_build_arp_reply(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			     uint32_t ip, const uint8_t dst_mac[6],
			     uint32_t dst_ip)
{
	return build_arp(buf, cap, dst_mac, mac, 2, ip, dst_mac, dst_ip);
}

uint32_t eth_clamp_lease(uint32_t s)
{
	if (!s) return 3600u;
	if (s < 60u) return 60u;
	if (s > 86400u) return 86400u;
	return s;
}
bool eth_parse_arp(const uint8_t *frame, uint32_t len, EthArp *out)
{
	if (!frame || !out || len < 42)
		return false;
	if (get_be16(frame + 12) != 0x0806)
		return false;
	const uint8_t *a = frame + 14;
	if (get_be16(a + 0) != 1 || get_be16(a + 2) != 0x0800 || a[4] != 6 ||
	    a[5] != 4)
		return false;
	out->opcode = get_be16(a + 6);
	if (out->opcode != 1 && out->opcode != 2)
		return false;
	memcpy(out->sender_mac, a + 8, 6);
	out->sender_ip = get_be32(a + 14);
	memcpy(out->target_mac, a + 18, 6);
	out->target_ip = get_be32(a + 24);
	return true;
}

uint32_t eth_build_icmp_echo(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			     const uint8_t dst_mac[6], uint32_t src_ip,
			     uint32_t dst_ip, uint16_t id, uint16_t seq)
{
	const uint32_t payload = 32;
	uint32_t total = 14 + 20 + 8 + payload;
	if (!buf || cap < total)
		return 0;
	memset(buf, 0, total);
	eth_header(buf, dst_mac, mac, 0x0800);
	uint8_t *ip = buf + 14;
	ip[0] = 0x45;
	put_be16(ip + 2, (uint16_t)(20 + 8 + payload));
	put_be16(ip + 4, seq);
	ip[8] = 64;
	ip[9] = 1; /* ICMP */
	put_be32(ip + 12, src_ip);
	put_be32(ip + 16, dst_ip);
	put_be16(ip + 10, eth_ip_checksum(ip, 20));
	uint8_t *icmp = ip + 20;
	icmp[0] = 8; /* echo request */
	put_be16(icmp + 4, id);
	put_be16(icmp + 6, seq);
	for (uint32_t i = 0; i < payload; i++)
		icmp[8 + i] = (uint8_t)i;
	put_be16(icmp + 2, eth_ip_checksum(icmp, 8 + payload));
	return total;
}

bool eth_parse_icmp_echo_reply(const uint8_t *frame, uint32_t len,
			       uint16_t id, uint16_t seq,
			       uint32_t *src_ip_out)
{
	if (!frame || len < 14 + 20 + 8)
		return false;
	if (get_be16(frame + 12) != 0x0800)
		return false;
	const uint8_t *ip = frame + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 1)
		return false;
	uint32_t ihl = (uint32_t)(ip[0] & 0x0F) * 4;
	uint32_t total = get_be16(ip + 2);
	if (ihl < 20 || 14 + ihl + 8 > len || total < ihl + 8 ||
	    14 + total > len)
		return false;
	const uint8_t *icmp = ip + ihl;
	if (icmp[0] != 0 /* echo reply */ || icmp[1] != 0)
		return false;
	if (get_be16(icmp + 4) != id)
		return false;
	if (seq != 0xFFFF && get_be16(icmp + 6) != seq)
		return false;
	if (src_ip_out)
		*src_ip_out = get_be32(ip + 12);
	return true;
}
