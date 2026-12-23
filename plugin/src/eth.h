// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 portable Ethernet/IP helpers: DHCP client, ARP, ICMP
// echo. Adapted from AnyWiFi360's proven in-plugin DHCP/ARP/ping logic
// (Omar's own GPL project), rewritten as host-testable C99. All IPv4
// addresses are host-order uint32 (192.168.42.1 == 0xC0A82A01); wire
// fields are written big-endian explicitly.
#ifndef ANYTETHER_ETH_H
#define ANYTETHER_ETH_H

#include <stdbool.h>
#include <stdint.h>

uint16_t eth_ip_checksum(const uint8_t *data, uint32_t len);

/* DHCP: build DISCOVER (msgtype 1) or REQUEST (3, needs offered_ip +
 * server_ip). Frame is Ethernet/IP/UDP/BOOTP broadcast. Returns frame
 * length or 0. xid is caller-chosen and must match replies. */
uint32_t eth_build_dhcp(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			uint32_t xid, uint8_t msgtype, uint32_t offered_ip,
			uint32_t server_ip);

typedef struct {
	uint8_t msgtype; /* 2 OFFER, 5 ACK, 6 NAK */
	uint32_t yiaddr;
	uint32_t server_ip;
	uint32_t gateway;
	uint32_t mask;
	uint32_t dns;
	uint32_t lease_seconds; /* 0 if option absent */
} EthDhcpReply;

/* Parse a DHCP reply frame (full Ethernet frame). Checks ethertype,
 * UDP ports 67->68, BOOTP op, xid and chaddr. */
bool eth_parse_dhcp_reply(const uint8_t *frame, uint32_t len,
			  const uint8_t mac[6], uint32_t xid,
			  EthDhcpReply *out);

/* ARP who-has (broadcast) and gratuitous ARP (announce ip->mac). */
uint32_t eth_build_arp_request(uint8_t *buf, uint32_t cap,
			       const uint8_t mac[6], uint32_t src_ip,
			       uint32_t target_ip);
uint32_t eth_build_arp_gratuitous(uint8_t *buf, uint32_t cap,
				  const uint8_t mac[6], uint32_t ip);
uint32_t eth_build_arp_reply(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			     uint32_t ip, const uint8_t dst_mac[6],
			     uint32_t dst_ip);

typedef struct {
	uint16_t opcode; /* 1 request, 2 reply */
	uint8_t sender_mac[6];
	uint32_t sender_ip;
	uint8_t target_mac[6];
	uint32_t target_ip;
} EthArp;

bool eth_parse_arp(const uint8_t *frame, uint32_t len, EthArp *out);

/* ICMP echo request to dst_ip via dst_mac; payload 32 bytes pattern. */
uint32_t eth_build_icmp_echo(uint8_t *buf, uint32_t cap, const uint8_t mac[6],
			     const uint8_t dst_mac[6], uint32_t src_ip,
			     uint32_t dst_ip, uint16_t id, uint16_t seq);

/* True if frame is an ICMP echo reply matching id/seq (any seq if
 * seq == 0xFFFF). *src_ip_out may be NULL. */
uint32_t eth_clamp_lease(uint32_t lease_seconds);
bool eth_parse_icmp_echo_reply(const uint8_t *frame, uint32_t len,
			       uint16_t id, uint16_t seq,
			       uint32_t *src_ip_out);

#endif
