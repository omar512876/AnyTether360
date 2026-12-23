// SPDX-License-Identifier: GPL-3.0-or-later
// Tether360 host tests: known-answer RNDIS byte vectors (these catch
// big-endian mistakes before the console does), descriptor fixtures,
// DHCP/ARP/ICMP round-trips, hostile-input bounds checks, and v2
// netstack pure logic (SA/DA translation, stage/mirror/revert gates).
#include <stdio.h>
#include <string.h>
#include "../plugin/src/rndis.h"
#include "../plugin/src/eth.h"
#include "../plugin/src/translate.h"
#include "../plugin/src/netstack_core.h"
#include "../plugin/src/nat.h"

static int checks, failures;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
	printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_BYTES(buf, expect, n) do { checks++; \
	if (memcmp(buf, expect, n) != 0) { failures++; \
		printf("FAIL %s:%d: bytes differ\n got:", __FILE__, __LINE__); \
		for (uint32_t i_ = 0; i_ < (n); i_++) printf(" %02X", (buf)[i_]); \
		printf("\n exp:"); \
		for (uint32_t i_ = 0; i_ < (n); i_++) printf(" %02X", (expect)[i_]); \
		printf("\n"); } } while (0)

static void test_le_helpers(void)
{
	uint8_t b[4];
	rndis_put_le32(b, 0x01010101u);
	CHECK(b[0] == 0x01 && b[3] == 0x01);
	rndis_put_le32(b, 0x80000002u);
	CHECK(b[0] == 0x02 && b[1] == 0 && b[2] == 0 && b[3] == 0x80);
	CHECK(rndis_get_le32(b) == 0x80000002u);
	rndis_put_le16(b, 0x1234);
	CHECK(b[0] == 0x34 && b[1] == 0x12);
	CHECK(rndis_get_le16(b) == 0x1234);
}

static void test_initialize_vector(void)
{
	uint8_t buf[64];
	uint32_t n = rndis_build_initialize(buf, sizeof buf, 1, 0x4000);
	static const uint8_t expect[24] = {
		0x02,0x00,0x00,0x00, /* INITIALIZE */
		0x18,0x00,0x00,0x00, /* length 24 */
		0x01,0x00,0x00,0x00, /* request id 1 */
		0x01,0x00,0x00,0x00, /* major 1 */
		0x00,0x00,0x00,0x00, /* minor 0 */
		0x00,0x40,0x00,0x00  /* max transfer 0x4000 LE */
	};
	CHECK(n == 24);
	CHECK_BYTES(buf, expect, 24);
	CHECK(rndis_build_initialize(buf, 10, 1, 0x4000) == 0);
}

static void test_query_vector(void)
{
	uint8_t buf[64];
	uint32_t n = rndis_build_query(buf, sizeof buf, 3,
				       RNDIS_OID_802_3_PERMANENT_ADDRESS);
	static const uint8_t expect[28] = {
		0x04,0x00,0x00,0x00, /* QUERY */
		0x1C,0x00,0x00,0x00, /* length 28 */
		0x03,0x00,0x00,0x00, /* request id 3 */
		0x01,0x01,0x01,0x01, /* OID permanent address */
		0x00,0x00,0x00,0x00, /* info length 0 */
		0x14,0x00,0x00,0x00, /* info offset 20 */
		0x00,0x00,0x00,0x00  /* vc handle */
	};
	CHECK(n == 28);
	CHECK_BYTES(buf, expect, 28);
	CHECK(RNDIS_OID_802_3_PERMANENT_ADDRESS == 0x01010101u);
	CHECK(RNDIS_OID_802_3_CURRENT_ADDRESS == 0x01010102u);
}

static void test_set_filter_vector(void)
{
	uint8_t buf[64];
	CHECK(RNDIS_DEFAULT_FILTER == 0x2Du);
	uint32_t n = rndis_build_set_u32(buf, sizeof buf, 2,
		RNDIS_OID_GEN_CURRENT_PACKET_FILTER, RNDIS_DEFAULT_FILTER);
	static const uint8_t expect[32] = {
		0x05,0x00,0x00,0x00, /* SET */
		0x20,0x00,0x00,0x00, /* length 32 */
		0x02,0x00,0x00,0x00, /* request id 2 */
		0x0E,0x01,0x01,0x00, /* OID_GEN_CURRENT_PACKET_FILTER LE */
		0x04,0x00,0x00,0x00, /* info length 4 */
		0x14,0x00,0x00,0x00, /* info offset 20 */
		0x00,0x00,0x00,0x00, /* vc handle */
		0x2D,0x00,0x00,0x00  /* directed|bcast|all-mcast|promisc */
	};
	CHECK(n == 32);
	CHECK_BYTES(buf, expect, 32);
}

static void test_keepalive_halt_vectors(void)
{
	uint8_t buf[64];
	CHECK(rndis_build_keepalive(buf, sizeof buf, 7) == 12);
	static const uint8_t ka[12] = { 8,0,0,0, 12,0,0,0, 7,0,0,0 };
	CHECK_BYTES(buf, ka, 12);
	CHECK(rndis_build_halt(buf, sizeof buf, 9) == 12);
	static const uint8_t halt[12] = { 3,0,0,0, 12,0,0,0, 9,0,0,0 };
	CHECK_BYTES(buf, halt, 12);
	CHECK(rndis_build_keepalive_complete(buf, sizeof buf, 7, 0) == 16);
	CHECK(rndis_get_le32(buf) == 0x80000008u);
}

static void put32(uint8_t *b, uint32_t off, uint32_t v)
{
	rndis_put_le32(b + off, v);
}

static void test_parse_completions(void)
{
	uint8_t buf[128];
	/* INITIALIZE complete, request 1, success, medium 802.3. */
	memset(buf, 0, sizeof buf);
	put32(buf, 0, 0x80000002u); put32(buf, 4, 52); put32(buf, 8, 1);
	put32(buf, 12, 0); put32(buf, 16, 1); put32(buf, 20, 0);
	put32(buf, 28, 0); put32(buf, 32, 1); put32(buf, 36, 0x4000);
	RndisInitializeComplete ic;
	CHECK(rndis_parse_initialize_complete(buf, 52, 1, &ic));
	CHECK(ic.status == 0 && ic.medium == 0 && ic.max_transfer_size == 0x4000);
	CHECK(!rndis_parse_initialize_complete(buf, 52, 2, &ic)); /* wrong id */
	CHECK(!rndis_parse_initialize_complete(buf, 30, 1, &ic)); /* truncated */
	put32(buf, 4, 9999); /* lying length */
	CHECK(!rndis_parse_initialize_complete(buf, 52, 1, &ic));

	/* QUERY complete with 6-byte MAC at offset 24 (info offset 16). */
	memset(buf, 0, sizeof buf);
	put32(buf, 0, 0x80000004u); put32(buf, 4, 30); put32(buf, 8, 3);
	put32(buf, 12, 0); put32(buf, 16, 6); put32(buf, 20, 16);
	static const uint8_t mac[6] = { 0x02,0x11,0x22,0x33,0x44,0x55 };
	memcpy(buf + 24, mac, 6);
	uint32_t status; const uint8_t *info; uint32_t ilen;
	CHECK(rndis_parse_query_complete(buf, 30, 3, &status, &info, &ilen));
	CHECK(status == 0 && ilen == 6 && memcmp(info, mac, 6) == 0);
	/* Hostile offset must be rejected, not read. */
	put32(buf, 20, 0xFFFFFFF0u);
	CHECK(!rndis_parse_query_complete(buf, 30, 3, &status, &info, &ilen));
	put32(buf, 20, 16); put32(buf, 16, 0xFFFFFFFFu);
	CHECK(!rndis_parse_query_complete(buf, 30, 3, &status, &info, &ilen));
	/* Failure status: well-formed, no info. */
	put32(buf, 16, 0); put32(buf, 12, 0xC0000001u);
	CHECK(rndis_parse_query_complete(buf, 30, 3, &status, &info, &ilen));
	CHECK(status == 0xC0000001u && ilen == 0);

	/* SET complete + INDICATE. */
	memset(buf, 0, sizeof buf);
	put32(buf, 0, 0x80000005u); put32(buf, 4, 16); put32(buf, 8, 2);
	put32(buf, 12, 0);
	CHECK(rndis_parse_status_complete(buf, 16, RNDIS_MSG_SET, 2, &status));
	CHECK(status == 0);
	CHECK(!rndis_parse_status_complete(buf, 16, RNDIS_MSG_KEEPALIVE, 2,
					   &status));
	memset(buf, 0, sizeof buf);
	put32(buf, 0, 7); put32(buf, 4, 16); put32(buf, 8, 0x4001000Bu);
	CHECK(rndis_parse_indicate_status(buf, 16, &status));
	CHECK(status == 0x4001000Bu);
	CHECK(!rndis_parse_indicate_status(buf, 8, &status));
}

static void test_packet_wrap_unwrap(void)
{
	uint8_t eth[60], buf[2048];
	for (int i = 0; i < 60; i++) eth[i] = (uint8_t)i;
	uint32_t n = rndis_wrap_packet(buf, sizeof buf, eth, 60, 512);
	CHECK(n == 44 + 60);
	static const uint8_t hdr[16] = {
		0x01,0x00,0x00,0x00, /* PACKET */
		0x68,0x00,0x00,0x00, /* length 104 */
		0x24,0x00,0x00,0x00, /* DataOffset 36 */
		0x3C,0x00,0x00,0x00  /* DataLength 60 */
	};
	CHECK_BYTES(buf, hdr, 16);
	CHECK(memcmp(buf + 44, eth, 60) == 0);
	uint32_t off = 0; const uint8_t *f; uint32_t flen;
	CHECK(rndis_next_packet(buf, n, &off, &f, &flen));
	CHECK(flen == 60 && memcmp(f, eth, 60) == 0 && off == n);
	CHECK(!rndis_next_packet(buf, n, &off, &f, &flen));

	/* ZLP avoidance: 44+468=512 exactly -> pad to 513. */
	static uint8_t big[468];
	memset(big, 0xAB, sizeof big);
	n = rndis_wrap_packet(buf, sizeof buf, big, sizeof big, 512);
	CHECK(n == 513);
	CHECK(rndis_get_le32(buf + 4) == 513);
	CHECK(buf[512] == 0);
	off = 0;
	CHECK(rndis_next_packet(buf, n, &off, &f, &flen));
	CHECK(flen == 468 && off == 513);
	/* Full-speed multiple 64: 44+20=64 -> 65. */
	n = rndis_wrap_packet(buf, sizeof buf, eth, 20, 64);
	CHECK(n == 65 && rndis_get_le32(buf + 4) == 65);
	/* No padding requested. */
	n = rndis_wrap_packet(buf, sizeof buf, eth, 20, 0);
	CHECK(n == 64);
	CHECK(rndis_wrap_packet(buf, 50, eth, 60, 512) == 0);
	CHECK(rndis_wrap_packet(buf, sizeof buf, eth, 0, 512) == 0);

	/* Two packets in one transfer. */
	uint8_t two[512];
	uint32_t n1 = rndis_wrap_packet(two, sizeof two, eth, 60, 0);
	uint32_t n2 = rndis_wrap_packet(two + n1, sizeof two - n1, eth, 42, 0);
	off = 0;
	CHECK(rndis_next_packet(two, n1 + n2, &off, &f, &flen) && flen == 60);
	CHECK(rndis_next_packet(two, n1 + n2, &off, &f, &flen) && flen == 42);
	CHECK(!rndis_next_packet(two, n1 + n2, &off, &f, &flen));
	/* Malformed: bad type, lying lengths, hostile data offset. */
	two[0] = 9; off = 0;
	CHECK(!rndis_next_packet(two, n1 + n2, &off, &f, &flen));
	two[0] = 1; put32(two, 4, 0xFFFFFFFFu); off = 0;
	CHECK(!rndis_next_packet(two, n1 + n2, &off, &f, &flen));
	put32(two, 4, n1); put32(two, 8, 0xFFFFFFF0u); off = 0;
	CHECK(!rndis_next_packet(two, n1 + n2, &off, &f, &flen));
}

/* Descriptor fixture builder. */
typedef struct { uint8_t b[512]; uint32_t n; } Desc;
static void d_add(Desc *d, const uint8_t *p, uint32_t n)
{
	memcpy(d->b + d->n, p, n);
	d->n += n;
}
static void d_config(Desc *d, uint8_t num_ifaces)
{
	uint8_t c[9] = { 9, 2, 0, 0, num_ifaces, 1, 0, 0x80, 250 };
	d_add(d, c, 9);
}
static void d_iface(Desc *d, uint8_t num, uint8_t cls, uint8_t sub,
		    uint8_t proto, uint8_t num_eps)
{
	uint8_t i[9] = { 9, 4, num, 0, num_eps, cls, sub, proto, 0 };
	d_add(d, i, 9);
}
static void d_ep(Desc *d, uint8_t addr, uint8_t attr, uint16_t mp)
{
	uint8_t e[7] = { 7, 5, addr, attr, (uint8_t)mp, (uint8_t)(mp >> 8), 0 };
	d_add(d, e, 7);
}
static void d_finish(Desc *d)
{
	d->b[2] = (uint8_t)d->n;
	d->b[3] = (uint8_t)(d->n >> 8);
}

static void test_descriptor_samsung_style(void)
{
	/* Samsung-style composite: RNDIS control E0/01/03 (int IN 0x81),
	 * CDC data 0A/00/00 (bulk 0x82/0x02, 512), plus an ADB-like
	 * vendor interface that must not be picked. */
	Desc d; d.n = 0;
	d_config(&d, 3);
	uint8_t iad[8] = { 8, 11, 0, 2, 0xE0, 0x01, 0x03, 0 };
	d_add(&d, iad, 8);
	d_iface(&d, 0, 0xE0, 0x01, 0x03, 1);
	uint8_t cs[5] = { 5, 0x24, 0x06, 0, 1 }; /* union master 0 slave 1 */
	d_add(&d, cs, 5);
	d_ep(&d, 0x81, 3, 16);
	d_iface(&d, 1, 0x0A, 0x00, 0x00, 2);
	d_ep(&d, 0x82, 2, 512);
	d_ep(&d, 0x02, 2, 512);
	d_iface(&d, 2, 0xFF, 0x42, 0x01, 2);
	d_ep(&d, 0x83, 2, 512);
	d_ep(&d, 0x03, 2, 512);
	d_finish(&d);
	RndisLayout lay;
	CHECK(rndis_parse_config_descriptor(d.b, d.n, &lay));
	CHECK(lay.found && lay.control_interface == 0 && lay.data_interface == 1);
	CHECK(lay.interrupt_in_addr == 0x81 && lay.interrupt_in_maxpacket == 16);
	CHECK(lay.bulk_in_addr == 0x82 && lay.bulk_out_addr == 0x02);
	CHECK(lay.bulk_in_maxpacket == 512 && lay.bulk_out_maxpacket == 512);
	CHECK(lay.config_value == 1 && lay.num_interfaces == 3);
}

static void test_descriptor_older_android(void)
{
	Desc d; d.n = 0;
	d_config(&d, 2);
	d_iface(&d, 0, 0x02, 0x02, 0xFF, 1);
	d_ep(&d, 0x81, 3, 64);
	d_iface(&d, 1, 0x0A, 0x00, 0x00, 2);
	d_ep(&d, 0x02, 2, 64); /* OUT listed first, full-speed */
	d_ep(&d, 0x82, 2, 64);
	d_finish(&d);
	RndisLayout lay;
	CHECK(rndis_parse_config_descriptor(d.b, d.n, &lay));
	CHECK(lay.bulk_in_addr == 0x82 && lay.bulk_out_addr == 0x02);
	CHECK(lay.bulk_in_maxpacket == 64);
	CHECK(rndis_is_control_class(0xE0, 0x01, 0x03));
	CHECK(rndis_is_control_class(0x02, 0x02, 0xFF));
	CHECK(rndis_is_control_class(0xEF, 0x04, 0x01));
	CHECK(!rndis_is_control_class(0x08, 0x06, 0x50)); /* mass storage */
	CHECK(!rndis_is_control_class(0xFF, 0x42, 0x01)); /* ADB */
}

static void test_descriptor_rejects(void)
{
	RndisLayout lay;
	/* MTP-only phone (tethering off): no RNDIS -> not found. */
	Desc d; d.n = 0;
	d_config(&d, 1);
	d_iface(&d, 0, 0x06, 0x01, 0x01, 3);
	d_ep(&d, 0x81, 2, 512);
	d_ep(&d, 0x01, 2, 512);
	d_ep(&d, 0x83, 3, 28);
	d_finish(&d);
	CHECK(!rndis_parse_config_descriptor(d.b, d.n, &lay));
	CHECK(!lay.found);
	/* Truncated / garbage must not crash or claim. */
	CHECK(!rndis_parse_config_descriptor(d.b, 5, &lay));
	CHECK(!rndis_parse_config_descriptor(NULL, 0, &lay));
	uint8_t junk[64];
	memset(junk, 0xFF, sizeof junk);
	CHECK(!rndis_parse_config_descriptor(junk, sizeof junk, &lay));
	/* Control present but no data interface. */
	Desc d2; d2.n = 0;
	d_config(&d2, 1);
	d_iface(&d2, 0, 0xE0, 0x01, 0x03, 1);
	d_ep(&d2, 0x81, 3, 16);
	d_finish(&d2);
	CHECK(!rndis_parse_config_descriptor(d2.b, d2.n, &lay));
	/* Descriptor length lies past the end. */
	Desc d3; d3.n = 0;
	d_config(&d3, 2);
	d_iface(&d3, 0, 0xE0, 0x01, 0x03, 1);
	d3.b[d3.n++] = 200; d3.b[d3.n++] = 0x24; /* bogus long CS desc */
	d_finish(&d3);
	CHECK(!rndis_parse_config_descriptor(d3.b, d3.n, &lay));
}

static const uint8_t MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t GW_MAC[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

static void test_dhcp(void)
{
	uint8_t buf[512];
	uint32_t n = eth_build_dhcp(buf, sizeof buf, MAC, 0x12345678u, 1, 0, 0);
	CHECK(n >= 300);
	CHECK(buf[12] == 0x08 && buf[13] == 0x00); /* IPv4 */
	CHECK(memcmp(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
	const uint8_t *d = buf + 14 + 20 + 8;
	CHECK(d[0] == 1 && d[1] == 1 && d[2] == 6);
	CHECK(d[4] == 0x12 && d[5] == 0x34 && d[6] == 0x56 && d[7] == 0x78);
	CHECK(memcmp(d + 28, MAC, 6) == 0);
	CHECK(d[236] == 0x63 && d[237] == 0x82 && d[238] == 0x53 && d[239] == 0x63);
	CHECK(d[240] == 53 && d[241] == 1 && d[242] == 1); /* DISCOVER */
	/* IP checksum verifies (sum over header incl. csum == 0). */
	CHECK(eth_ip_checksum(buf + 14, 20) == 0);

	/* Craft an OFFER from the phone: 192.168.42.129/24 gw .1 */
	uint8_t reply[512];
	memset(reply, 0, sizeof reply);
	memcpy(reply, MAC, 6);
	memcpy(reply + 6, GW_MAC, 6);
	reply[12] = 0x08; reply[13] = 0x00;
	uint8_t *ip = reply + 14;
	ip[0] = 0x45; ip[2] = 0x01; ip[3] = 0x2C; ip[8] = 64; ip[9] = 17;
	ip[12] = 192; ip[13] = 168; ip[14] = 42; ip[15] = 1;
	ip[16] = 255; ip[17] = 255; ip[18] = 255; ip[19] = 255;
	uint8_t *udp = ip + 20;
	udp[0] = 0; udp[1] = 67; udp[2] = 0; udp[3] = 68;
	uint8_t *b = udp + 8;
	b[0] = 2; b[1] = 1; b[2] = 6;
	b[4] = 0x12; b[5] = 0x34; b[6] = 0x56; b[7] = 0x78;
	b[16] = 192; b[17] = 168; b[18] = 42; b[19] = 129; /* yiaddr */
	memcpy(b + 28, MAC, 6);
	b[236] = 0x63; b[237] = 0x82; b[238] = 0x53; b[239] = 0x63;
	uint32_t o = 240;
	b[o++] = 53; b[o++] = 1; b[o++] = 2; /* OFFER */
	b[o++] = 54; b[o++] = 4; b[o++] = 192; b[o++] = 168; b[o++] = 42; b[o++] = 1;
	b[o++] = 1; b[o++] = 4; b[o++] = 255; b[o++] = 255; b[o++] = 255; b[o++] = 0;
	b[o++] = 3; b[o++] = 4; b[o++] = 192; b[o++] = 168; b[o++] = 42; b[o++] = 1;
	b[o++] = 6; b[o++] = 4; b[o++] = 192; b[o++] = 168; b[o++] = 42; b[o++] = 1;
	b[o++] = 51; b[o++] = 4; b[o++] = 0; b[o++] = 0; b[o++] = 0x0E; b[o++] = 0x10;
	b[o++] = 255;
	EthDhcpReply r;
	{ uint32_t tot = 20 + 8 + o; ip[2]=(uint8_t)(tot>>8); ip[3]=(uint8_t)tot;
	  udp[4]=(uint8_t)((8+o)>>8); udp[5]=(uint8_t)(8+o); }
	CHECK(eth_parse_dhcp_reply(reply, 14 + 20 + 8 + o, MAC, 0x12345678u, &r));
	CHECK(r.msgtype == 2);
	CHECK(r.yiaddr == 0xC0A82A81u);
	CHECK(r.gateway == 0xC0A82A01u && r.server_ip == 0xC0A82A01u);
	CHECK(r.mask == 0xFFFFFF00u && r.dns == 0xC0A82A01u);
	CHECK(r.lease_seconds == 3600);
	CHECK(!eth_parse_dhcp_reply(reply, 14 + 20 + 8 + o, MAC, 0x99999999u, &r));
	CHECK(!eth_parse_dhcp_reply(reply, 100, MAC, 0x12345678u, &r));

	/* REQUEST carries offered IP + server. */
	n = eth_build_dhcp(buf, sizeof buf, MAC, 0x12345678u, 3,
			   0xC0A82A81u, 0xC0A82A01u);
	d = buf + 14 + 20 + 8;
	CHECK(d[240] == 53 && d[242] == 3);
	CHECK(d[243] == 50 && d[245] == 192 && d[248] == 129);
	CHECK(d[249] == 54 && d[251] == 192 && d[254] == 1);
}

static void test_arp_icmp(void)
{
	uint8_t buf[128];
	uint32_t n = eth_build_arp_request(buf, sizeof buf, MAC,
					   0xC0A82A81u, 0xC0A82A01u);
	CHECK(n == 42);
	EthArp a;
	CHECK(eth_parse_arp(buf, n, &a));
	CHECK(a.opcode == 1 && a.sender_ip == 0xC0A82A81u &&
	      a.target_ip == 0xC0A82A01u);
	CHECK(memcmp(a.sender_mac, MAC, 6) == 0);
	n = eth_build_arp_reply(buf, sizeof buf, GW_MAC, 0xC0A82A01u, MAC,
				0xC0A82A81u);
	CHECK(eth_parse_arp(buf, n, &a) && a.opcode == 2);
	CHECK(a.sender_ip == 0xC0A82A01u && memcmp(a.sender_mac, GW_MAC, 6) == 0);
	CHECK(!eth_parse_arp(buf, 20, &a));

	n = eth_build_icmp_echo(buf, sizeof buf, MAC, GW_MAC, 0xC0A82A81u,
				0xC0A82A01u, 0x4242, 3);
	CHECK(n == 14 + 20 + 8 + 32);
	CHECK(eth_ip_checksum(buf + 14, 20) == 0);
	CHECK(eth_ip_checksum(buf + 14 + 20, 8 + 32) == 0);
	/* Turn it into a reply and parse it back. */
	buf[14 + 20] = 0;
	buf[14 + 20 + 2] = buf[14 + 20 + 3] = 0;
	uint16_t c = eth_ip_checksum(buf + 14 + 20, 8 + 32);
	buf[14 + 20 + 2] = (uint8_t)(c >> 8);
	buf[14 + 20 + 3] = (uint8_t)c;
	/* swap IPs so src is the gateway */
	uint8_t tmp[4];
	memcpy(tmp, buf + 14 + 12, 4);
	memcpy(buf + 14 + 12, buf + 14 + 16, 4);
	memcpy(buf + 14 + 16, tmp, 4);
	uint32_t src = 0;
	CHECK(eth_parse_icmp_echo_reply(buf, n, 0x4242, 3, &src));
	CHECK(src == 0xC0A82A01u);
	CHECK(!eth_parse_icmp_echo_reply(buf, n, 0x4242, 4, &src));
	CHECK(!eth_parse_icmp_echo_reply(buf, n, 0x1111, 3, &src));
}

/* ---- v2 netstack: translation + pure gates ---- */
static const uint8_t TITLE_MAC[6] = { 0x00, 0x22, 0x48, 0xAA, 0xBB, 0xCC };
static const uint8_t OWN_MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t PEER_MAC[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01 };

static void test_translate_arp(void)
{
	uint8_t buf[64];
	/* Outbound ARP request: SA + sender HA title -> own, DA
	 * broadcast and zero target HA untouched. */
	uint32_t n = eth_build_arp_request(buf, sizeof buf, TITLE_MAC,
					   0x0A141E6Cu, 0x0A141EB4u);
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) == 2);
	CHECK(memcmp(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
	CHECK(memcmp(buf + 6, OWN_MAC, 6) == 0);
	EthArp a;
	CHECK(eth_parse_arp(buf, n, &a));
	CHECK(memcmp(a.sender_mac, OWN_MAC, 6) == 0);
	CHECK(a.sender_ip == 0x0A141E6Cu && a.target_ip == 0x0A141EB4u);
	/* Gratuitous: target HA also title -> own (3 rewrites). */
	n = eth_build_arp_gratuitous(buf, sizeof buf, TITLE_MAC, 0x0A141E6Cu);
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) == 3);
	/* Inbound ARP reply: DA + target HA own -> title, sender peer
	 * untouched. */
	n = eth_build_arp_reply(buf, sizeof buf, PEER_MAC, 0x0A141EB4u,
				OWN_MAC, 0x0A141E6Cu);
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 2);
	CHECK(memcmp(buf, TITLE_MAC, 6) == 0);
	CHECK(memcmp(buf + 6, PEER_MAC, 6) == 0);
	CHECK(eth_parse_arp(buf, n, &a));
	CHECK(memcmp(a.sender_mac, PEER_MAC, 6) == 0);
	CHECK(memcmp(a.target_mac, TITLE_MAC, 6) == 0);
	/* Broadcast-DA inbound ARP: DA stays broadcast, target HA
	 * still own -> title. */
	memcpy(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6);
	memcpy(buf + 32, OWN_MAC, 6);
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 1);
	CHECK(memcmp(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
	CHECK(memcmp(buf + 32, TITLE_MAC, 6) == 0);
	/* Truncated ARP: invalid, byte-for-byte untouched. */
	uint8_t before[64];
	memcpy(before, buf, sizeof buf);
	CHECK(at_translate_inbound(buf, 30, TITLE_MAC, OWN_MAC) ==
	      AT_TRANSLATE_INVALID);
	CHECK(memcmp(buf, before, sizeof buf) == 0);
}

static void test_translate_ip_bcast_mcast(void)
{
	uint8_t buf[128];
	/* Outbound ICMP: SA title -> own only. */
	uint32_t n = eth_build_icmp_echo(buf, sizeof buf, TITLE_MAC,
					 PEER_MAC, 0x0A141E6Cu, 0x0A141EB4u,
					 0x4242, 1);
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) == 1);
	CHECK(memcmp(buf, PEER_MAC, 6) == 0);
	CHECK(memcmp(buf + 6, OWN_MAC, 6) == 0);
	/* Inbound multicast DA never rewritten; SA peer untouched. */
	memcpy(buf, "\x01\x00\x5E\x00\x00\xFB", 6);
	memcpy(buf + 6, PEER_MAC, 6);
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 0);
	CHECK(buf[0] == 0x01 && buf[5] == 0xFB);
	/* Inbound broadcast DA never rewritten. */
	memcpy(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6);
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 0);
	/* Inbound unicast DA own -> title. */
	memcpy(buf, OWN_MAC, 6);
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 1);
	CHECK(memcmp(buf, TITLE_MAC, 6) == 0);
	/* Plugin-originated (SA already own) outbound: no-op. */
	memcpy(buf + 6, OWN_MAC, 6);
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) == 0);
	/* Identity guards: zero/multicast identity, NULL, short. */
	static const uint8_t zero[6] = { 0, 0, 0, 0, 0, 0 };
	static const uint8_t mcast[6] = { 0x01, 0, 0x5E, 0, 0, 1 };
	CHECK(at_translate_outbound(buf, n, zero, OWN_MAC) ==
	      AT_TRANSLATE_INVALID);
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, mcast) ==
	      AT_TRANSLATE_INVALID);
	CHECK(at_translate_outbound(NULL, n, TITLE_MAC, OWN_MAC) ==
	      AT_TRANSLATE_INVALID);
	CHECK(at_translate_outbound(buf, 10, TITLE_MAC, OWN_MAC) ==
	      AT_TRANSLATE_INVALID);
	/* title == own: no-op. */
	CHECK(at_translate_outbound(buf, n, OWN_MAC, OWN_MAC) == 0);
}

static void test_translate_dhcp(void)
{
	uint8_t buf[512];
	/* Outbound DISCOVER: SA + chaddr title -> own. */
	uint32_t n = eth_build_dhcp(buf, sizeof buf, TITLE_MAC,
				    0x12345678u, 1, 0, 0);
	/* Add client-id option 61 type-1 title MAC before END. */
	uint8_t *d = buf + 14 + 20 + 8;
	uint32_t o = 240;
	while (d[o] != 255)
		o += 2 + d[o + 1];
	d[o] = 61; d[o + 1] = 7; d[o + 2] = 1;
	memcpy(d + o + 3, TITLE_MAC, 6);
	d[o + 9] = 255;
	/* Fix IP/UDP lengths for the grown payload. */
	uint32_t dhcp_len = o + 10;
	uint32_t udp_len = 8 + dhcp_len;
	uint32_t ip_len = 20 + udp_len;
	buf[14 + 2] = (uint8_t)(ip_len >> 8);
	buf[14 + 3] = (uint8_t)ip_len;
	buf[14 + 20 + 4] = (uint8_t)(udp_len >> 8);
	buf[14 + 20 + 5] = (uint8_t)udp_len;
	n = 14 + ip_len;
	/* Non-zero UDP checksum must be recomputed, not zeroed. */
	buf[14 + 20 + 6] = 0x12; buf[14 + 20 + 7] = 0x34;
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) == 3);
	CHECK(memcmp(buf + 6, OWN_MAC, 6) == 0);
	CHECK(memcmp(d + 28, OWN_MAC, 6) == 0);
	CHECK(memcmp(d + o + 3, OWN_MAC, 6) == 0);
	CHECK(buf[14 + 20 + 6] != 0 || buf[14 + 20 + 7] != 0);
	/* Broadcast DA + broadcast flag preserved. */
	CHECK(memcmp(buf, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
	/* Malformed option overrun: invalid + untouched. */
	uint8_t before[512];
	memcpy(before, buf, sizeof buf);
	d[o + 1] = 250;
	CHECK(at_translate_outbound(buf, n, TITLE_MAC, OWN_MAC) ==
	      AT_TRANSLATE_INVALID);
	d[o + 1] = 7;
	CHECK(memcmp(buf, before, sizeof buf) == 0);
	/* Inbound direction on a client frame: not DHCP server
	 * traffic, header only (DA broadcast untouched). */
	CHECK(at_translate_inbound(buf, n, TITLE_MAC, OWN_MAC) == 0);
}

static void test_ns_stage_parse(void)
{
	CHECK(at_ns_parse_stage("A\n", 2) == 1);
	CHECK(at_ns_parse_stage(" b ", 3) == 2);
	CHECK(at_ns_parse_stage("C", 1) == 3);
	CHECK(at_ns_parse_stage("c\r\n", 3) == 3);
	CHECK(at_ns_parse_stage("", 0) == 0);
	CHECK(at_ns_parse_stage("off\n", 4) == 0);
	CHECK(at_ns_parse_stage("D\n", 2) == 0);
	CHECK(at_ns_parse_stage("  \n", 3) == 0);
	CHECK(at_ns_parse_stage("AB", 2) == 1);
}

static void test_ns_guard_parse(void)
{
	CHECK(at_ns_parse_strikes("0\n", 2, true) == 0);
	CHECK(at_ns_parse_strikes("1\n", 2, true) == 1);
	CHECK(at_ns_parse_strikes("2\n", 2, true) == 2);
	CHECK(at_ns_parse_strikes("", 0, false) == 0);
	CHECK(at_ns_parse_strikes("", 0, true) == 0);
	CHECK(at_ns_parse_strikes("junk", 4, true) == 2);
	CHECK(at_ns_marker_state("RISKY v2 phase=stageA tick_ms=1", 30) == 1);
	CHECK(at_ns_marker_state("risky\n", 6) == 1);
	CHECK(at_ns_marker_state("CLEAR v2 phase=stable-60s", 24) == 0);
	CHECK(at_ns_marker_state("", 0) == 0);
	CHECK(at_ns_marker_state("v58 risky phase=x", 17) == 1);
	CHECK(at_ns_marker_state("RISKYX", 6) == 0);
	uint32_t ns; bool dis, safe;
	at_ns_boot_guard_decide(true, 0, &ns, &dis, &safe);
	CHECK(ns == 1 && dis && !safe);
	at_ns_boot_guard_decide(true, 1, &ns, &dis, &safe);
	CHECK(ns == 2 && dis && safe);
	at_ns_boot_guard_decide(false, 1, &ns, &dis, &safe);
	CHECK(ns == 1 && !dis && !safe);
	at_ns_boot_guard_decide(false, 2, &ns, &dis, &safe);
	CHECK(ns == 2 && dis && safe);
	at_ns_boot_guard_decide(false, 0, &ns, &dis, &safe);
	CHECK(ns == 0 && !dis && !safe);
}

static void test_ns_detour_state(void)
{
	uint32_t inf, bl, dn;
	const char *s = "v2 inflight=8 blacklist=0x004 done=0x3FB\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == 8 && bl == 0x004 && dn == (0x3FBu & ~0x004u));
	s = "v2 inflight=10 blacklist=0x000 done=0x3FF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == AT_NS_STAGEA_NONE && dn == 0x3FF);
	/* AnyWiFi-tagged state must not skip detours in this binary. */
	s = "v58 inflight=10 blacklist=0x000 done=0x3FF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == AT_NS_STAGEA_NONE && bl == 0 && dn == 0);
	s = "junk";
	at_ns_detour_state_parse(s, 4, &inf, &bl, &dn);
	CHECK(inf == AT_NS_STAGEA_NONE && bl == 0 && dn == 0);
	/* Install order is a permutation, Xmit/Attach last. */
	uint32_t seen = 0;
	for (int i = 0; i < 10; i++)
		seen |= 1u << at_ns_stagea_order[i];
	CHECK(seen == 0x3FF);
	CHECK(at_ns_stagea_order[8] == 3 && at_ns_stagea_order[9] == 1);
}

static void test_ns_gates(void)
{
	CHECK(at_ns_stage_passthrough(1) && at_ns_stage_passthrough(2));
	CHECK(!at_ns_stage_passthrough(0) && !at_ns_stage_passthrough(3));
	CHECK(at_ns_stagec_ready(3, true, 3, false, false));
	CHECK(!at_ns_stagec_ready(3, false, 3, false, false));
	CHECK(!at_ns_stagec_ready(3, true, 2, false, false));
	CHECK(!at_ns_stagec_ready(2, true, 3, false, false));
	CHECK(!at_ns_stagec_ready(3, true, 3, true, false));
	CHECK(!at_ns_stagec_ready(3, true, 3, false, true));
	/* Link gate: lease + gateway MAC + ping reply all required. */
	CHECK(at_ns_link_ready(true, 0x0A141E6Cu, 4, true, 4));
	CHECK(!at_ns_link_ready(false, 0x0A141E6Cu, 4, true, 4));
	CHECK(!at_ns_link_ready(true, 0, 4, true, 4));
	CHECK(!at_ns_link_ready(true, 0x0A141E6Cu, 3, true, 4));
	CHECK(!at_ns_link_ready(true, 0x0A141E6Cu, 4, false, 4));
	CHECK(!at_ns_link_ready(true, 0x0A141E6Cu, 4, true, 0));
	/* Stage A timing. */
	CHECK(!at_ns_stagea_due(1000, 1000 + 59999));
	CHECK(at_ns_stagea_due(1000, 1000 + 60000));
	CHECK(at_ns_stagea_due(0xFFFFF000u, 0xFFFFF000u + 60000u));
	/* v4: Stage C safer settle (30 s, not v3's 8 s) */
	CHECK(!at_ns_stage_due(3, 1000, 1000 + 8000));
	CHECK(!at_ns_stage_due(3, 1000, 1000 + 29999));
	CHECK(at_ns_stage_due(3, 1000, 1000 + 30000));
	CHECK(!at_ns_stage_due(1, 1000, 1000 + 30000));
	CHECK(at_ns_stage_due(2, 1000, 1000 + 60000));
}

static void test_ns_stagec_v4(void)
{
	/* Install due: 30 s settle AND title stable 10 s, 90 s cap. */
	CHECK(!at_ns_stagec_install_due(1000, 1000 + 8000, 60000));
	CHECK(!at_ns_stagec_install_due(1000, 1000 + 29999, 60000));
	CHECK(!at_ns_stagec_install_due(1000, 1000 + 30000, 9999));
	CHECK(at_ns_stagec_install_due(1000, 1000 + 30000, 10000));
	CHECK(!at_ns_stagec_install_due(1000, 1000 + 89999, 0));
	CHECK(at_ns_stagec_install_due(1000, 1000 + 90000, 0));
	/* Wrap-safe. */
	CHECK(at_ns_stagec_install_due(0xFFFFF000u,
				       0xFFFFF000u + 30000u, 10000));
	CHECK(!at_ns_stagec_install_due(0xFFFFF000u,
					0xFFFFF000u + 30000u, 0));
	/* Only essential hooks wanted in Stage C; Detach (the v3
	 * freeze point) and the other diagnostics are not. */
	CHECK(at_ns_stagec_hook_wanted(AT_NS_HOOK_ATTACH));
	CHECK(at_ns_stagec_hook_wanted(AT_NS_HOOK_GETLINK));
	CHECK(at_ns_stagec_hook_wanted(AT_NS_HOOK_XMIT));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_DETACH));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_FLUSH));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_GETSTATS));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_GETOPT));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_SETOPT));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_MCAST));
	CHECK(!at_ns_stagec_hook_wanted(AT_NS_HOOK_SETUNICAST));
	CHECK(!at_ns_stagec_hook_wanted(10));
	/* Sequence: Attach, GetLinkState, Xmit via stagea positions. */
	CHECK(AT_NS_STAGEC_HOOK_COUNT == 3);
	CHECK(at_ns_stagea_order[at_ns_stagec_order[0]] ==
	      AT_NS_HOOK_ATTACH);
	CHECK(at_ns_stagea_order[at_ns_stagec_order[1]] ==
	      AT_NS_HOOK_GETLINK);
	CHECK(at_ns_stagea_order[at_ns_stagec_order[2]] ==
	      AT_NS_HOOK_XMIT);
	/* Capture throttling: Attach always, others sparse, none
	 * once a user is known. */
	CHECK(at_ns_capture_due(AT_NS_HOOK_ATTACH, 7, 0));
	CHECK(at_ns_capture_due(AT_NS_HOOK_XMIT, 1, 0));
	CHECK(!at_ns_capture_due(AT_NS_HOOK_XMIT, 2, 0));
	CHECK(!at_ns_capture_due(AT_NS_HOOK_XMIT, 1023, 0));
	CHECK(at_ns_capture_due(AT_NS_HOOK_XMIT, 1024, 0));
	CHECK(at_ns_capture_due(AT_NS_HOOK_GETLINK, 2048, 0));
	CHECK(at_ns_capture_due(AT_NS_HOOK_ATTACH, 1, 1)); /* v7.1 stale replace */
	CHECK(at_ns_capture_due(AT_NS_HOOK_XMIT, 1024, 2)); /* v7.1 title switch */
}

static void test_ns_mirror_worthy(void)
{
	CHECK(at_ns_stageb_mirror_worthy(0x0800, 1, 0, 0)); /* ICMP */
	CHECK(!at_ns_stageb_mirror_worthy(0x0806, 0, 0, 0)); /* ARP */
	CHECK(!at_ns_stageb_mirror_worthy(0x0800, 17, 68, 67)); /* DHCP */
	CHECK(!at_ns_stageb_mirror_worthy(0x0800, 17, 67, 68));
	CHECK(!at_ns_stageb_mirror_worthy(0x0800, 17, 53, 53)); /* DNS */
	CHECK(!at_ns_stageb_mirror_worthy(0x0800, 6, 80, 1234)); /* TCP */
	CHECK(!at_ns_stageb_mirror_worthy(0x86DD, 58, 0, 0)); /* IPv6 */
	CHECK(at_ns_stageb_window_open(1000, 1000 + 599999));
	CHECK(!at_ns_stageb_window_open(1000, 1000 + 600000));
}

static void test_ns_revert(void)
{
	CHECK(!at_ns_revert_due(1000, 1000 + 119999, false));
	CHECK(at_ns_revert_due(1000, 1000 + 120000, false));
	CHECK(!at_ns_revert_due(1000, 1000 + 120000, true));
	CHECK(!at_ns_revert_due(1000, 1000 + 999999, true));
	/* Wrap-safe. */
	CHECK(at_ns_revert_due(0xFFFFF000u, 0xFFFFF000u + 120000u, false));
	CHECK(!at_ns_revert_due(0xFFFFF000u, 0xFFFFF000u + 60000u, false));
}

static void test_ns_inbound_relevant(void)
{
	uint8_t buf[512];
	uint32_t n = eth_build_icmp_echo(buf, sizeof buf, PEER_MAC,
					 TITLE_MAC, 0x0A141EB4u, 0x0A141E6Cu,
					 0x4242, 1);
	CHECK(at_ns_inbound_relevant(buf, n, 1)); /* unicast to us */
	CHECK(!at_ns_inbound_relevant(buf, n, 0)); /* promiscuous */
	CHECK(!at_ns_inbound_relevant(buf, n, 3)); /* multicast */
	CHECK(!at_ns_inbound_relevant(buf, n, 4)); /* bcast ICMP */
	n = eth_build_arp_request(buf, sizeof buf, PEER_MAC, 0x0A141EB4u,
				  0x0A141E6Cu);
	CHECK(at_ns_inbound_relevant(buf, n, 4)); /* broadcast ARP */
	/* Broadcast DHCP server->client counts; client->server not. */
	n = eth_build_dhcp(buf, sizeof buf, TITLE_MAC, 0x12345678u, 1, 0, 0);
	CHECK(!at_ns_inbound_relevant(buf, n, 4));
	buf[14 + 20] = 0; buf[14 + 21] = 67;
	buf[14 + 22] = 0; buf[14 + 23] = 68;
	CHECK(at_ns_inbound_relevant(buf, n, 4));
	CHECK(!at_ns_inbound_relevant(buf, 10, 1));
	CHECK(!at_ns_inbound_relevant(NULL, n, 1));
	/* Plugin ping reply detection. */
	n = eth_build_icmp_echo(buf, sizeof buf, PEER_MAC, TITLE_MAC,
				0x0A141EB4u, 0x0A141E6Cu, 0xA720, 1);
	CHECK(!at_ns_is_plugin_ping_reply(buf, n, 0xA720)); /* request */
	buf[14 + 20] = 0; /* echo reply */
	CHECK(at_ns_is_plugin_ping_reply(buf, n, 0xA720));
	CHECK(!at_ns_is_plugin_ping_reply(buf, n, 0x1111));
}


static void test_ns_v5(void)
{
	/* Title-range user object from hardware must validate;
	 * kernel range too; junk/unaligned/low/high rejected. */
	CHECK(at_ns_user_ptr_plausible(0x3A0C6B88u)); /* hw user */
	CHECK(at_ns_user_ptr_plausible(0x3001C028u)); /* hw frame */
	CHECK(at_ns_user_ptr_plausible(0x800D2708u)); /* kernel */
	CHECK(!at_ns_user_ptr_plausible(0x20000000u));
	CHECK(at_ns_user_ptr_plausible(0x7A07F4A4u)); /* 64K system */
	CHECK(!at_ns_user_ptr_plausible(0x7F000000u)); /* MMIO */
	CHECK(at_ns_code_ptr_plausible(0x800D2708u));
	CHECK(!at_ns_code_ptr_plausible(0x3A010000u)); /* data != code */
	CHECK(!at_ns_code_ptr_plausible(0x800D270Au));
	CHECK(!at_ns_user_ptr_plausible(0x3A0C6B8Au)); /* unaligned */
	CHECK(!at_ns_user_ptr_plausible(0u));
	CHECK(!at_ns_user_ptr_plausible(0x00010000u));
	CHECK(!at_ns_user_ptr_plausible(0x1FFFFFFCu));
	CHECK(!at_ns_user_ptr_plausible(0xC0000000u));
	CHECK(!at_ns_user_ptr_plausible(0xFFFFFFFFu));
	/* Attach-info fields: exact masks, plausible callbacks,
	 * title-range ctx/callbacks accepted (v5 fix). */
	CHECK(at_ns_attach_info_fields_valid(0, 0x1A, 0x3A0C6B88u,
		0x82010000u, 0x82010100u, 0x82010200u));
	CHECK(!at_ns_attach_info_fields_valid(0, 0x1A, 0x3A0C6B88u,
		0x3A010000u, 0x82010100u, 0x82010200u)); /* cb in data */
	CHECK(at_ns_attach_info_fields_valid(0x10, 0x14, 0,
		0x800D1000u, 0x800D1100u, 0x800D1200u));
	CHECK(!at_ns_attach_info_fields_valid(0, 0x1B, 0,
		0x82010000u, 0x82010100u, 0x82010200u)); /* mask */
	CHECK(!at_ns_attach_info_fields_valid(0, 0x1A, 0,
		0, 0x82010100u, 0x82010200u)); /* recv null */
	CHECK(!at_ns_attach_info_fields_valid(0, 0x1A, 0x1234u,
		0x82010000u, 0x82010100u, 0x82010200u)); /* ctx junk */
	CHECK(!at_ns_attach_info_fields_valid(0x10000, 0x1A, 0,
		0x82010000u, 0x82010100u, 0x82010200u)); /* flags */
	CHECK(!at_ns_attach_info_fields_valid(0, 0x1A, 0,
		0x3A010002u, 0x3A010100u, 0x3A010200u)); /* unaligned cb */
	/* Xmit: never eat without completion. */
	CHECK(at_ns_xmit_decide(true, true, true, true) ==
	      AT_NS_XMIT_FORWARD_ORIGINAL); /* mirror-complete */
	CHECK(at_ns_xmit_decide(true, true, true, false) ==
	      AT_NS_XMIT_FORWARD_ORIGINAL); /* never eat, either way */
	CHECK(at_ns_xmit_decide(false, true, true, true) ==
	      AT_NS_XMIT_ORIGINAL);
	CHECK(at_ns_xmit_decide(true, false, true, true) ==
	      AT_NS_XMIT_ORIGINAL);
	CHECK(at_ns_xmit_decide(true, true, false, true) ==
	      AT_NS_XMIT_ORIGINAL);
	/* LinkState shapes from hardware. */
	CHECK(at_ns_linkstate_decide(0x3, 0, false, true) ==
	      AT_NS_LINKSTATE_ORIGINAL); /* pre-claim mask */
	CHECK(at_ns_linkstate_decide(0xB, 0, false, true) ==
	      AT_NS_LINKSTATE_MERGE); /* post-claim mask, link up */
	CHECK(at_ns_linkstate_decide(0xB, 0, false, false) ==
	      AT_NS_LINKSTATE_ORIGINAL); /* link down: no masking */
	CHECK(at_ns_linkstate_decide(0x8, 0, false, true) ==
	      AT_NS_LINKSTATE_ANSWER);
	CHECK(at_ns_linkstate_decide(0x8, 0, false, false) ==
	      AT_NS_LINKSTATE_ANSWER);
	CHECK(at_ns_linkstate_decide(0x3A0C6B88u, 8, true, true) ==
	      AT_NS_LINKSTATE_ANSWER);
	CHECK(at_ns_linkstate_decide(0x3A0C6B80u, 8, false, true) ==
	      AT_NS_LINKSTATE_ORIGINAL); /* a1=8 but a0 not a user */
	CHECK(at_ns_linkstate_decide(0x1, 0, false, true) ==
	      AT_NS_LINKSTATE_ORIGINAL);
	CHECK(AT_NS_LINKSTATE_UP == 0x00010000u);
	/* XAM claim/unclaim round-trip + refuse junk words. */
	bool ok = false;
	CHECK(at_ns_xam_claim(0x3, &ok) == 0xB && ok);
	CHECK(at_ns_xam_unclaim(0xB, &ok) == 0x3 && ok);
	CHECK(at_ns_xam_unclaim(0x3, &ok) == 0x3 && ok);
	CHECK(at_ns_xam_claim(0x1B, &ok) == 0x1B && ok);
	CHECK(at_ns_xam_unclaim(0x1B, &ok) == 0x13 && ok);
	CHECK(at_ns_xam_claim(0, &ok) == 0 && !ok);
	CHECK(at_ns_xam_unclaim(0xFFFFFFFFu, &ok) == 0xFFFFFFFFu && !ok);
	CHECK(at_ns_xam_claim(0x40, &ok) == 0x40 && !ok);
}

/* ---- v6 NAT / title-IP identity ---- */
static void nat_test_cfg(AtNatState *st)
{
	AtNatConfig cfg;
	memset(&cfg, 0, sizeof cfg);
	cfg.title_ip = 0xC0A80132u; /* 192.168.1.50 */
	cfg.title_mask = 0xFFFFFF00u;
	cfg.title_gw = 0xC0A80101u;
	cfg.title_dns = 0xC0A80101u;
	cfg.phone_ip = 0x0A141EF5u; /* 10.20.30.245 */
	cfg.phone_gw = 0x0A141EB4u; /* 10.20.30.180 */
	cfg.phone_dns = 0x0A141EB4u;
	cfg.phone_mask = 0xFFFFFF00u;
	cfg.title_mac[0]=0x00; cfg.title_mac[1]=0x11; cfg.title_mac[2]=0x22;
	cfg.title_mac[3]=0x33; cfg.title_mac[4]=0x44; cfg.title_mac[5]=0x55;
	cfg.own_mac[0]=0x0A; cfg.own_mac[1]=0x82; cfg.own_mac[2]=0x6B;
	cfg.own_mac[3]=0xA3; cfg.own_mac[4]=0xEB; cfg.own_mac[5]=0x70;
	cfg.gw_mac[0]=0x26; cfg.gw_mac[1]=0x46; cfg.gw_mac[2]=0xB5;
	cfg.gw_mac[3]=0xF2; cfg.gw_mac[4]=0xAB; cfg.gw_mac[5]=0xB2;
	cfg.gw_mac_known = true;
	at_nat_init(st, &cfg);
}
static uint32_t mk_ip_frame(uint8_t *buf, const uint8_t da[6],
			    const uint8_t sa[6], uint32_t src, uint32_t dst,
			    uint8_t proto, uint16_t sport, uint16_t dport,
			    uint32_t payload_len)
{
	uint32_t total = 20 + 8 + payload_len, i;
	memset(buf, 0, 14 + total);
	memcpy(buf, da, 6); memcpy(buf + 6, sa, 6);
	buf[12] = 0x08; buf[13] = 0x00;
	buf[14] = 0x45;
	buf[16] = (uint8_t)(total >> 8); buf[17] = (uint8_t)total;
	buf[22] = 64; buf[23] = proto;
	buf[26]=(uint8_t)(src>>24); buf[27]=(uint8_t)(src>>16);
	buf[28]=(uint8_t)(src>>8); buf[29]=(uint8_t)src;
	buf[30]=(uint8_t)(dst>>24); buf[31]=(uint8_t)(dst>>16);
	buf[32]=(uint8_t)(dst>>8); buf[33]=(uint8_t)dst;
	{
		uint16_t c = eth_ip_checksum(buf + 14, 20);
		buf[24] = (uint8_t)(c >> 8); buf[25] = (uint8_t)c;
	}
	buf[34]=(uint8_t)(sport>>8); buf[35]=(uint8_t)sport;
	buf[36]=(uint8_t)(dport>>8); buf[37]=(uint8_t)dport;
	if (proto == 17) {
		uint32_t ul = 8 + payload_len;
		buf[38]=(uint8_t)(ul>>8); buf[39]=(uint8_t)ul;
	}
	for (i = 0; i < payload_len; i++)
		buf[42 + i] = (uint8_t)(0xA0 + i);
	return 14 + total;
}
static bool ip_csum_ok(const uint8_t *f)
{
	return eth_ip_checksum(f + 14, 20) == 0;
}
static void test_nat_v6(void)
{
	AtNatState st;
	uint8_t frame[512], reply[512];
	uint32_t n, rlen;
	static const uint8_t router_mac[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0x01};
	static const uint8_t pc_mac[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0x02};
	nat_test_cfg(&st);
	/* TCP SYN title -> internet: NAT forward, src rewritten */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 6, 12345, 443, 20);
	CHECK(at_nat_outbound(&st, frame, n, true, 1000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(frame[26]==10 && frame[27]==20 && frame[28]==30 &&
	      frame[29]==245);
	CHECK(memcmp(frame, st.cfg.gw_mac, 6) == 0);
	CHECK(memcmp(frame + 6, st.cfg.own_mac, 6) == 0);
	CHECK(ip_csum_ok(frame));
	CHECK(at_nat_mapping_count(&st) == 1);
	/* R7: off-LAN dst DA no longer teaches gw MAC */
	CHECK(!st.cfg.title_gw_mac_known);
	/* reply internet -> phone lease: reverse NAT deliver */
	n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
			0x08080808u, 0x0A141EF5u, 6, 443, 12345, 20);
	CHECK(at_nat_inbound(&st, frame, n, 2000) == AT_NAT_RX_DELIVER);
	CHECK(frame[30]==192 && frame[31]==168 && frame[32]==1 &&
	      frame[33]==50);
	CHECK(memcmp(frame, st.cfg.title_mac, 6) == 0);
	CHECK(memcmp(frame + 6, st.cfg.own_mac, 6) == 0); /* R7 SA own */
	CHECK(ip_csum_ok(frame));
	/* unsolicited inbound: drop */
	n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
			0x01010101u, 0x0A141EF5u, 6, 443, 9999, 20);
	CHECK(at_nat_inbound(&st, frame, n, 2000) == AT_NAT_RX_DROP);
	CHECK(st.rx_no_mapping >= 1);
	/* LAN FTP reply: local only, never phone */
	n = mk_ip_frame(frame, pc_mac, st.cfg.title_mac,
			0xC0A80132u, 0xC0A80164u, 6, 21, 50000, 100);
	CHECK(at_nat_outbound(&st, frame, n, false, 3000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_lan_local == 1);
	/* DNS to router: redirected to phone DNS, reply src restored */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0xC0A80101u, 17, 53000, 53, 20);
	CHECK(at_nat_outbound(&st, frame, n, true, 4000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(frame[30]==10 && frame[33]==180);
	n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
			0x0A141EB4u, 0x0A141EF5u, 17, 53, 53000, 40);
	CHECK(at_nat_inbound(&st, frame, n, 5000) == AT_NAT_RX_DELIVER);
	CHECK(frame[26]==192 && frame[29]==1); /* src back to router */
	CHECK(frame[33]==50);
	/* ARP who-has gateway: proxy only wired-down */
	{
		uint8_t arp[42];
		memset(arp, 0, sizeof arp);
		memset(arp, 0xFF, 6);
		memcpy(arp + 6, st.cfg.title_mac, 6);
		arp[12]=0x08; arp[13]=0x06; arp[15]=1; arp[16]=0x08;
		arp[18]=6; arp[19]=4; arp[21]=1;
		memcpy(arp + 22, st.cfg.title_mac, 6);
		arp[28]=192; arp[29]=168; arp[30]=1; arp[31]=50;
		arp[38]=192; arp[39]=168; arp[40]=1; arp[41]=1;
		CHECK(at_nat_outbound(&st, arp, 42, false, 6000, reply,
				      sizeof reply, &rlen) ==
		      AT_NAT_TX_LOCAL_ONLY); /* R0 first suppressed */
		CHECK(at_nat_outbound(&st, arp, 42, true, 6000, reply,
				      sizeof reply, &rlen) ==
		      AT_NAT_TX_REPLY_TO_TITLE);
		CHECK(rlen == 60 && reply[21] == 2);
		CHECK(reply[28]==192 && reply[31]==1);
		CHECK(memcmp(reply + 22, st.cfg.own_mac, 6) == 0);
	}
	/* DHCP discover src0: R0 first suppressed Ethernet-in,
	 * repeat >=500 ms bridges (Flow B evidence) */
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0x12345678u, 1, 0, 0);
	CHECK(n > 0);
	CHECK(at_nat_outbound(&st, frame, n, false, 7000, reply,
			      sizeof reply, &rlen) ==
	      AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_bridge_suppressed == 1);
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0x12345678u, 1, 0, 0);
	CHECK(at_nat_outbound(&st, frame, n, false, 8000, reply,
			      sizeof reply, &rlen) ==
	      AT_NAT_TX_FORWARD);
	CHECK(st.tx_dhcp_forwarded == 1);
	/* renew from known title IP: local identity answer */
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0x12345678u, 1, 0, 0);
	frame[26]=192; frame[27]=168; frame[28]=1; frame[29]=50;
	CHECK(at_nat_outbound(&st, frame, n, true, 7000, reply,
			      sizeof reply, &rlen) ==
	      AT_NAT_TX_REPLY_TO_TITLE);
	{
		EthDhcpReply r;
		CHECK(eth_parse_dhcp_reply(reply, rlen, st.cfg.title_mac,
					   0x12345678u, &r));
		CHECK(r.msgtype == 2);
		CHECK(r.yiaddr == 0xC0A80132u);
		CHECK(r.gateway == 0xC0A80101u);
		CHECK(r.dns == 0xC0A80101u);
	}
	/* ICMP echo NAT + reply */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080404u, 1, 0x1111, 0, 16);
	frame[34]=8; frame[35]=0; /* echo request, id at +38 */
	frame[38]=0x11; frame[39]=0x11;
	CHECK(at_nat_outbound(&st, frame, n, true, 8000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
			0x08080404u, 0x0A141EF5u, 1, 0, 0, 16);
	frame[38]=0x11; frame[39]=0x11;
	CHECK(at_nat_inbound(&st, frame, n, 9000) == AT_NAT_RX_DELIVER);
	CHECK(frame[33]==50);
	/* fragment dropped, broadcast local, other-src local */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 6, 1111, 80, 20);
	frame[20] |= 0x20; /* MF first fragment: v7 forwards + maps */
	CHECK(at_nat_outbound(&st, frame, n, true, 10000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0xFFFFFFFFu, 17, 137, 137, 10);
	CHECK(at_nat_outbound(&st, frame, n, true, 10000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_LOCAL_ONLY);
	/* learn title IP from scratch */
	{
		AtNatState st2;
		nat_test_cfg(&st2);
		st2.cfg.title_ip = 0; st2.cfg.title_gw = 0;
		st2.cfg.title_dns = 0;
		n = mk_ip_frame(frame, router_mac, st2.cfg.title_mac,
				0xC0A80132u, 0x08080808u, 6, 2222, 80, 20);
		CHECK(at_nat_outbound(&st2, frame, n, true, 1000, reply,
				      sizeof reply, &rlen) ==
		      AT_NAT_TX_FORWARD);
		CHECK(st2.cfg.title_ip == 0xC0A80132u);
		CHECK(st2.cfg.title_gw == 0xC0A80101u);
	}
	/* mapping expiry */
	at_nat_expire(&st, 5000000); /* v7 TCP timeout 1 h */
	CHECK(at_nat_mapping_count(&st) == 0);
	/* classify */
	{
		AtFrameInfo fi;
		n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
				0xC0A80132u, 0xC0A80101u, 17, 53000, 53, 20);
		CHECK(at_frame_classify(frame, n, &fi));
		CHECK(fi.is_dns && fi.dst_port == 53 && fi.ip_proto == 17);
	}
}

/* ---- v7 boot/bridge + NAT hardening ---- */
static void test_nat_v7(void)
{
	AtNatState st;
	uint8_t frame[512], reply[512];
	uint32_t n, rlen;
	static const uint8_t router_mac[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0x01};
	/* boot flow: no title identity, DHCP discover forwarded */
	nat_test_cfg(&st);
	st.cfg.title_ip = 0; st.cfg.title_gw = 0; st.cfg.title_dns = 0;
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0xAABBCCDDu, 1, 0, 0);
	CHECK(at_nat_outbound(&st, frame, n, true, 1000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.tx_dhcp_forwarded == 1);
	CHECK(memcmp(frame + 6, st.cfg.own_mac, 6) == 0);
	/* phone DHCP offer for title chaddr delivered, yiaddr learned */
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0xAABBCCDDu, 2, 0x0A141E64u, 0x0A141EB4u);
	/* eth_build_dhcp builds client frame; morph to server reply */
	frame[34]=0; frame[35]=67; frame[36]=0; frame[37]=68;
	frame[26]=10; frame[27]=20; frame[28]=30; frame[29]=180;
	frame[30]=255; frame[31]=255; frame[32]=255; frame[33]=255;
	frame[42]=2; /* BOOTREPLY */
	frame[58]=10; frame[59]=20; frame[60]=30; frame[61]=100;
	CHECK(at_nat_inbound(&st, frame, n, 2000) == AT_NAT_RX_DELIVER);
	CHECK(st.cfg.title_phone_ip == 0); /* OFFER = tentative only */
	CHECK(st.dhcp_tentative_ip == 0x0A141E64u);
	CHECK(st.rx_dhcp_delivered == 1);
	/* P1: repeated identical authenticated OFFER (users=0,
	 * no ACK elicitable) must NOT promote the unaccepted
	 * lease to title_phone_ip; it only refreshes tentative.
	 * Promotion needs title acceptance (REQUEST/ACK/use). */
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0xAABBCCDDu, 2, 0x0A141E64u, 0x0A141EB4u);
	frame[34]=0; frame[35]=67; frame[36]=0; frame[37]=68;
	frame[26]=10; frame[27]=20; frame[28]=30; frame[29]=180;
	frame[30]=255; frame[31]=255; frame[32]=255; frame[33]=255;
	frame[42]=2;
	frame[58]=10; frame[59]=20; frame[60]=30; frame[61]=100;
	st.bypass_blocked = true; /* LAN won: OFFER must not reopen */
	CHECK(at_nat_inbound(&st, frame, n, 3000) == AT_NAT_RX_DELIVER);
	CHECK(st.bypass_blocked);
	st.bypass_blocked = false;
	CHECK(st.cfg.title_phone_ip == 0);
	CHECK(st.dhcp_tentative_ip == 0x0A141E64u);
	CHECK(st.rx_dhcp_tentative_promoted == 0);
	CHECK(!at_nat_title_phone_fresh(&st, 3000));
	/* Title acceptance: REQUEST selecting the tentative
	 * yiaddr (opt50) promotes it -- the Manager Flow B
	 * chain still completes once a user registers. */
	n = eth_build_dhcp(frame, sizeof frame, st.cfg.title_mac,
			   0xAABBCCDDu, 3, 0x0A141E64u, 0x0A141EB4u);
	CHECK(at_nat_outbound(&st, frame, n, true, 4000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.cfg.title_phone_ip == 0x0A141E64u);
	CHECK(st.dhcp_tentative_ip == 0);
	CHECK(st.rx_dhcp_tentative_promoted == 1);
	CHECK(at_nat_title_phone_fresh(&st, 4000));
	/* assumed gw/dns seeding on title learn (LAN-only traffic) */
	nat_test_cfg(&st);
	st.cfg.title_ip = 0; st.cfg.title_gw = 0; st.cfg.title_dns = 0;
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0xC0A80164u, 6, 21, 50000, 10);
	CHECK(at_nat_outbound(&st, frame, n, false, 1000, reply,
			      sizeof reply, &rlen) ==
	      AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.cfg.title_ip == 0xC0A80132u);
	CHECK(st.cfg.title_gw == 0xC0A80101u && st.cfg.title_gw_assumed);
	CHECK(st.cfg.title_dns == 0xC0A80101u && st.cfg.title_dns_assumed);
	/* DNS to assumed gw redirected */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0xC0A80101u, 17, 53001, 53, 20);
	CHECK(at_nat_outbound(&st, frame, n, true, 2000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.tx_dns_redirected == 1);
	CHECK(frame[30]==10 && frame[33]==180);
	/* MSS clamp on SYN */
	nat_test_cfg(&st);
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 6, 12346, 443, 20);
	frame[34+12] = 0x60; /* TCP hdr len 24 */
	frame[34+13] = 0x02; /* SYN */
	frame[34+20] = 2; frame[34+21] = 4;
	frame[34+22] = 0x05; frame[34+23] = 0xB4; /* MSS 1460 */
	CHECK(at_nat_outbound(&st, frame, n, true, 1000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.tx_mss_clamped == 1);
	CHECK(frame[34+22] == 0x05 && frame[34+23] == 0x50); /* 1360 */
	/* generic proto NAT + reply */
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 47, 0, 0, 20);
	CHECK(at_nat_outbound(&st, frame, n, true, 2000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.tx_generic_proto == 1);
	n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
			0x08080808u, 0x0A141EF5u, 47, 0, 0, 20);
	CHECK(at_nat_inbound(&st, frame, n, 3000) == AT_NAT_RX_DELIVER);
	CHECK(frame[33]==50);
	/* non-first fragment forwarded via mapping ip_id */
	nat_test_cfg(&st);
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 17, 40000, 123, 100);
	frame[18]=0x12; frame[19]=0x34; frame[20]=0x20; /* MF */
	CHECK(at_nat_outbound(&st, frame, n, true, 1000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 17, 0, 0, 100);
	frame[18]=0x12; frame[19]=0x34;
	frame[20]=0x00; frame[21]=0xB9; /* offset 185*8 */
	CHECK(at_nat_outbound(&st, frame, n, true, 1100, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	CHECK(st.tx_frag_forwarded == 2); /* first+non-first */
	/* ICMP dest-unreach reverse NAT */
	nat_test_cfg(&st);
	n = mk_ip_frame(frame, router_mac, st.cfg.title_mac,
			0xC0A80132u, 0x08080808u, 17, 40001, 53, 20);
	CHECK(at_nat_outbound(&st, frame, n, true, 1000, reply,
			      sizeof reply, &rlen) == AT_NAT_TX_FORWARD);
	{
		uint8_t emb[512];
		uint32_t en = mk_ip_frame(emb, st.cfg.own_mac,
			st.cfg.gw_mac, 0x0A141EF5u, 0x08080808u,
			17, 40001, 53, 8);
		(void)en;
		n = mk_ip_frame(frame, st.cfg.own_mac, st.cfg.gw_mac,
				0x0A141EB4u, 0x0A141EF5u, 1, 0, 0, 8 + 28);
		frame[34]=3; frame[35]=3; /* dest unreachable, port */
		memcpy(frame + 42, emb + 14, 28);
		CHECK(at_nat_inbound(&st, frame, n, 2000) ==
		      AT_NAT_RX_DELIVER);
		CHECK(st.rx_icmp_error_delivered == 1);
		CHECK(frame[33]==50); /* outer dst title */
		CHECK(frame[42+12]==192 && frame[42+15]==50);
	}
	/* ARP bridge: title phone-subnet ARP forwarded, reply delivered */
	nat_test_cfg(&st);
	st.cfg.title_phone_ip = 0x0A141E64u;
	{
		uint8_t arp[42];
		memset(arp, 0, sizeof arp);
		memset(arp, 0xFF, 6);
		memcpy(arp + 6, st.cfg.title_mac, 6);
		arp[12]=0x08; arp[13]=0x06; arp[15]=1; arp[16]=0x08;
		arp[18]=6; arp[19]=4; arp[21]=1;
		memcpy(arp + 22, st.cfg.title_mac, 6);
		arp[28]=10; arp[29]=20; arp[30]=30; arp[31]=100;
		arp[38]=10; arp[39]=20; arp[40]=30; arp[41]=180;
		CHECK(at_nat_outbound(&st, arp, 42, true, 1000, reply,
				      sizeof reply, &rlen) ==
		      AT_NAT_TX_FORWARD);
		CHECK(st.tx_arp_forwarded == 1);
		memset(arp, 0, sizeof arp);
		memcpy(arp, st.cfg.own_mac, 6);
		memcpy(arp + 6, st.cfg.gw_mac, 6);
		arp[12]=0x08; arp[13]=0x06; arp[15]=1; arp[16]=0x08;
		arp[18]=6; arp[19]=4; arp[21]=2;
		memcpy(arp + 22, st.cfg.gw_mac, 6);
		arp[28]=10; arp[29]=20; arp[30]=30; arp[31]=180;
		memcpy(arp + 32, st.cfg.title_mac, 6);
		arp[38]=10; arp[39]=20; arp[40]=30; arp[41]=100;
		CHECK(at_nat_inbound(&st, arp, 42, 2000) ==
		      AT_NAT_RX_DELIVER);
		CHECK(st.rx_arp_delivered == 1);
	}
}

int main(void)
{
	test_le_helpers();
	test_initialize_vector();
	test_query_vector();
	test_set_filter_vector();
	test_keepalive_halt_vectors();
	test_parse_completions();
	test_packet_wrap_unwrap();
	test_descriptor_samsung_style();
	test_descriptor_older_android();
	test_descriptor_rejects();
	test_dhcp();
	test_arp_icmp();
	test_translate_arp();
	test_translate_ip_bcast_mcast();
	test_translate_dhcp();
	test_ns_stage_parse();
	test_ns_guard_parse();
	test_ns_detour_state();
	test_ns_gates();
	test_ns_stagec_v4();
	test_ns_mirror_worthy();
	test_ns_revert();
	test_ns_inbound_relevant();
	test_ns_v5();
	test_nat_v6();
	test_nat_v7();
	/* Last-flow cache: repeat flow reuses its mapping (no new
	 * entry), expired cached inbound still drops, and a session
	 * flush cannot resurrect a cached mapping. */
	{
		AtNatState st; uint8_t fr[512], rep[512];
		uint32_t nn, rl;
		static const uint8_t rmac[6] =
			{0xAA,0xBB,0xCC,0xDD,0xEE,0x01};
		nat_test_cfg(&st);
		nn = mk_ip_frame(fr, rmac, st.cfg.title_mac, 0xC0A80132u,
				 0x08080808u, 17, 40001, 53, 20);
		/* DNS-shaped dst port but public dst: plain NAT */
		CHECK(at_nat_outbound(&st, fr, nn, true, 1000, rep,
				      sizeof rep, &rl) ==
		      AT_NAT_TX_FORWARD);
		nn = mk_ip_frame(fr, rmac, st.cfg.title_mac, 0xC0A80132u,
				 0x01010101u, 17, 40002, 123, 20);
		CHECK(at_nat_outbound(&st, fr, nn, true, 1000, rep,
				      sizeof rep, &rl) ==
		      AT_NAT_TX_FORWARD);
		CHECK(at_nat_mapping_count(&st) == 2);
		/* repeat second flow twice: cache hit, still 2 maps */
		nn = mk_ip_frame(fr, rmac, st.cfg.title_mac, 0xC0A80132u,
				 0x01010101u, 17, 40002, 123, 20);
		CHECK(at_nat_outbound(&st, fr, nn, true, 2000, rep,
				      sizeof rep, &rl) ==
		      AT_NAT_TX_FORWARD);
		CHECK(at_nat_mapping_count(&st) == 2);
		CHECK(st.map[1].packets_out == 2);
		/* inbound via cache, then past UDP timeout: drop */
		nn = mk_ip_frame(fr, st.cfg.own_mac, st.cfg.gw_mac,
				 0x01010101u, 0x0A141EF5u, 17, 123, 40002,
				 20);
		CHECK(at_nat_inbound(&st, fr, nn, 3000) ==
		      AT_NAT_RX_DELIVER);
		nn = mk_ip_frame(fr, st.cfg.own_mac, st.cfg.gw_mac,
				 0x01010101u, 0x0A141EF5u, 17, 123, 40002,
				 20);
		CHECK(at_nat_inbound(&st, fr, nn, 3000 + 300001) ==
		      AT_NAT_RX_DROP);
		/* flush: same outbound recreates exactly one mapping */
		at_nat_session_end(&st);
		CHECK(at_nat_mapping_count(&st) == 0);
		at_nat_set_phone(&st, 0x0A141EF5u, 0x0A141EB4u,
				 0x0A141EB4u, 0xFFFFFF00u,
				 st.cfg.own_mac, st.cfg.gw_mac, true);
		nn = mk_ip_frame(fr, rmac, st.cfg.title_mac, 0xC0A80132u,
				 0x01010101u, 17, 40002, 123, 20);
		CHECK(at_nat_outbound(&st, fr, nn, true, 400000, rep,
				      sizeof rep, &rl) ==
		      AT_NAT_TX_FORWARD);
		CHECK(at_nat_mapping_count(&st) == 1);
	}
	/* v7.1 helpers */
	CHECK(eth_clamp_lease(0)==3600 && eth_clamp_lease(10)==60);
	CHECK(eth_clamp_lease(999999)==86400 && eth_clamp_lease(3600)==3600);
	CHECK(at_ns_linkstate_flowb(1,0x10000,false,true,true)==0x1000Bu);
	CHECK(at_ns_linkstate_flowb(3,0x10000,false,true,true)==0x1000Bu);
	CHECK(at_ns_linkstate_flowb(1,0x1000B,true,true,true)==0x1000B);
	CHECK(at_ns_linkstate_flowb(1,0x10000,false,false,true)==0x10000u);
	CHECK(at_ns_linkstate_flowb(8,0,false,true,true)==0x10000u);
	CHECK(at_ns_linkstate_flowb(2,0x10000,false,true,true)==0x1000Bu); /* R4 consistent */
	CHECK(at_ns_linkstate_flowb(0,0x10000,false,true,true)==0x1000Bu);
	CHECK(at_ns_queue_prio_budget(16,true)==12);
	CHECK(at_ns_queue_prio_budget(16,false)==16);
	CHECK(at_ns_queue_prio_budget(32,true)==24);
	CHECK(at_ns_queue_prio_budget(32,false)==32);
	CHECK(AT_TX_DRAIN_BUDGET==32u);
	CHECK(at_wait_step_us(0)==100u);
	CHECK(at_wait_step_us(1999)==100u);
	CHECK(at_wait_step_us(2000)==250u);
	CHECK(at_wait_step_us(19999)==250u);
	CHECK(at_wait_step_us(20000)==1000u);
	CHECK(at_wait_step_us(2000000)==1000u);
	{ AtFrameInfo fi; uint8_t fr[512];
	  uint32_t nn = eth_build_dhcp(fr,sizeof fr,MAC,1,1,0,0);
	  CHECK(at_frame_classify_lite(fr,nn,&fi) && fi.is_dhcp);
	  CHECK(fi.dhcp_msgtype==0); /* lite: no option scan */ }
	/* v7.3 F3/F4/F5 pure helpers */
	CHECK(at_ns_recent(true,1000,31000,30000));
	CHECK(!at_ns_recent(true,1000,31001,30000));
	CHECK(!at_ns_recent(false,1000,2000,30000));
	CHECK(at_ns_phone_fresh(true,0x0A141EF5u,4,true,true,1000,true,1000,3600,20000));
	CHECK(!at_ns_phone_fresh(true,0x0A141EF5u,4,true,true,1000,true,1000,3600,32000)); /* ping stale >30s */
	CHECK(!at_ns_phone_fresh(true,0x0A141EF5u,0,true,true,1000,true,1000,3600,20000));
	CHECK(!at_ns_phone_fresh(true,0x0A141EF5u,4,true,true,1000,true,1000,60,200000)); /* lease expired */
	CHECK(at_ns_release_rising(false,true));
	CHECK(!at_ns_release_rising(true,true));
	CHECK(!at_ns_release_rising(true,false));
	CHECK(at_ns_extension_credit(5,6,7,7));
	CHECK(at_ns_extension_credit(5,5,7,8));
	CHECK(!at_ns_extension_credit(5,5,7,7));
	CHECK(at_ns_reg_refresh_ms(12345)==12345);
	CHECK(at_ns_user_identity_eq(1,2,3,4,5,1,2,3,4,5));
	CHECK(!at_ns_user_identity_eq(1,2,3,4,5,9,2,3,4,5));
	CHECK(!at_ns_user_identity_eq(1,0,3,4,5,1,0,3,4,5));
	/* v8 log-forensics: DHCP path credit / grace / clock / log */
	CHECK(at_ns_dhcp_path_credit(2, true, true, false)); /* OFFER */
	CHECK(at_ns_dhcp_path_credit(5, true, true, false)); /* ACK */
	CHECK(!at_ns_dhcp_path_credit(6, true, true, false)); /* NAK */
	CHECK(!at_ns_dhcp_path_credit(2, false, true, false));
	CHECK(!at_ns_dhcp_path_credit(2, true, false, false));
	CHECK(!at_ns_dhcp_path_credit(2, true, true, true)); /* force */
	/* P1 split: path credit = extension only; verified
	 * half requires actual delivery. Zero-delivery OFFER
	 * (Manager users=0) extends but never verifies, so a
	 * later outbound forward cannot latch verified. */
	CHECK(!at_ns_dhcp_verified_credit(2, true, false, true, false));
	CHECK(!at_ns_dhcp_verified_credit(5, true, false, true, false));
	CHECK(at_ns_dhcp_verified_credit(2, true, true, true, false));
	CHECK(at_ns_dhcp_verified_credit(5, true, true, true, false));
	CHECK(!at_ns_dhcp_verified_credit(6, true, true, true, false));
	CHECK(!at_ns_dhcp_verified_credit(2, true, true, false, false));
	CHECK(!at_ns_dhcp_verified_credit(2, true, true, true, true));
	CHECK(at_ns_title_switch_grace(true, true, false, false, 0));
	CHECK(at_ns_title_switch_grace(true, true, false, false, 3));
	CHECK(!at_ns_title_switch_grace(true, true, false, false, 4));
	CHECK(!at_ns_title_switch_grace(true, true, true, false, 0));
	CHECK(!at_ns_title_switch_grace(true, true, false, true, 0));
	CHECK(!at_ns_title_switch_grace(false, true, false, false, 0));
	CHECK(!at_ns_revert_clock_runs(false, true, false)); /* pre-CONNECTED */
	CHECK(!at_ns_revert_clock_runs(true, false, false)); /* eth-in */
	CHECK(at_ns_revert_clock_runs(true, true, false));
	CHECK(at_ns_revert_clock_runs(false, false, true)); /* force proof */
	CHECK(at_ns_users0_walk_due(1000, 16000, true, 0));
	CHECK(!at_ns_users0_walk_due(1000, 15999, true, 0));
	CHECK(!at_ns_users0_walk_due(1000, 99999, true, 1));
	CHECK(!at_ns_users0_walk_due(1000, 99999, false, 0));
	CHECK(at_ns_log_rotate_due(262145, 262144));
	CHECK(!at_ns_log_rotate_due(262144, 262144));
	CHECK(!at_ns_log_rotate_due(999999, 0));
	CHECK(at_ns_log_ring_drop("ab\ncd\nef\n", 9, 9) == 0);
	CHECK(at_ns_log_ring_drop("ab\ncd\nef\n", 9, 6) == 3);
	CHECK(at_ns_log_ring_drop("ab\ncd\nef\n", 9, 5) == 6);
	CHECK(at_ns_log_ring_drop("abcdef", 6, 3) == 6);
	CHECK(at_ns_log_ring_drop(NULL, 6, 3) == 0);
	/* v8.2 ethernet-in replay (hardware log): title on
	 * LAN 192.168.1.50, plugin phone 10.20.30.113,
	 * phone gw 10.20.30.223, wired_down=false. 21 ARP
	 * who-has LAN peer .116 + 17 multicast frames must
	 * all drain LOCAL_ONLY (sent=0 is correct, not a
	 * stall), with tx_arp_lan_local counting the ARP. */
	{
		AtNatState st;
		AtTxAccounting acct;
		uint8_t frame[512], reply[512];
		uint32_t n, rlen, i, sent = 0;
		static const uint8_t mcast_mac[6] =
			{0x01,0x00,0x5E,0x00,0x00,0xFB};
		nat_test_cfg(&st);
		st.cfg.phone_ip = 0x0A141E71u; /* 10.20.30.113 */
		st.cfg.phone_gw = 0x0A141EDFu; /* 10.20.30.223 */
		st.cfg.phone_dns = 0x0A141EDFu;
		memset(&acct, 0, sizeof acct);
		for (i = 0; i < 21; i++) {
			n = eth_build_arp_request(
				frame, sizeof frame, st.cfg.title_mac,
				0xC0A80132u, 0xC0A80174u); /* .116 */
			CHECK(n > 0);
			at_tx_acct_enqueue(&acct);
			{
				uint32_t act = at_nat_outbound(
					&st, frame, n, false,
					1000 + i * 100, reply,
					sizeof reply, &rlen);
				CHECK(act == AT_NAT_TX_LOCAL_ONLY);
				at_tx_acct_drain(&acct);
				at_tx_acct_action(&acct, act);
				if (act == AT_NAT_TX_FORWARD)
					sent++;
			}
		}
		for (i = 0; i < 17; i++) {
			n = mk_ip_frame(frame, mcast_mac,
					st.cfg.title_mac,
					0xC0A80132u, 0xE00000FBu,
					17, 5353, 5353, 20);
			at_tx_acct_enqueue(&acct);
			{
				uint32_t act = at_nat_outbound(
					&st, frame, n, false,
					4000 + i * 100, reply,
					sizeof reply, &rlen);
				CHECK(act == AT_NAT_TX_LOCAL_ONLY);
				at_tx_acct_drain(&acct);
				at_tx_acct_action(&acct, act);
				if (act == AT_NAT_TX_FORWARD)
					sent++;
			}
		}
		CHECK(sent == 0);
		CHECK(st.tx_arp == 21);
		CHECK(st.tx_arp_lan_local == 21);
		CHECK(st.cfg.title_phone_ip == 0);
		CHECK(acct.queued == 38 && acct.drained == 38);
		CHECK(acct.local_only == 38);
		CHECK(acct.nat_drop == 0 && acct.reply_title == 0);
		CHECK(acct.depth == 0 && acct.flushed == 0);
		CHECK(acct.depth_highwater == 1);
		CHECK(at_tx_acct_residual(&acct) == 0);
		/* ARP to title gateway is NOT lan_local: first
		 * ethernet-in who-has-gw is suppressed local
		 * (Flow B guard), repeat >=500 ms opens proxy. */
		n = eth_build_arp_request(frame, sizeof frame,
					  st.cfg.title_mac,
					  0xC0A80132u, 0xC0A80101u);
		CHECK(at_nat_outbound(&st, frame, n, false, 10000,
				      reply, sizeof reply, &rlen) ==
		      AT_NAT_TX_LOCAL_ONLY);
		CHECK(st.tx_arp_lan_local == 21);
		CHECK(st.tx_arp_proxy_suppressed >= 1);
		n = eth_build_arp_request(frame, sizeof frame,
					  st.cfg.title_mac,
					  0xC0A80132u, 0xC0A80101u);
		CHECK(at_nat_outbound(&st, frame, n, false, 10600,
				      reply, sizeof reply, &rlen) ==
		      AT_NAT_TX_REPLY_TO_TITLE);
		CHECK(st.tx_arp_lan_local == 21);
	}
	/* v8.2 TX accounting invariant + orig/skip counters. */
	{
		AtTxAccounting a;
		uint32_t i;
		memset(&a, 0, sizeof a);
		for (i = 0; i < 5; i++)
			at_tx_acct_enqueue(&a);
		CHECK(a.queued == 5 && a.depth == 5);
		CHECK(a.depth_highwater == 5);
		at_tx_acct_drain(&a);
		at_tx_acct_action(&a, AT_NAT_TX_LOCAL_ONLY);
		at_tx_acct_drain(&a);
		at_tx_acct_action(&a, AT_NAT_TX_DROP);
		at_tx_acct_drain(&a);
		at_tx_acct_action(&a, AT_NAT_TX_REPLY_TO_TITLE);
		at_tx_acct_drain(&a);
		at_tx_acct_action(&a, AT_NAT_TX_FORWARD);
		CHECK(a.drained == 4 && a.depth == 1);
		CHECK(a.local_only == 1 && a.nat_drop == 1);
		CHECK(a.reply_title == 1);
		at_tx_acct_flush(&a);
		CHECK(a.flushed == 1 && a.depth == 0);
		CHECK(a.queued == a.drained + a.depth + a.flushed);
		CHECK(at_tx_acct_residual(&a) == 0);
		/* LAN hook skip: not queued, not mirrored. */
		at_tx_acct_skip_lan(&a);
		at_tx_acct_skip_lan(&a);
		CHECK(a.skip_lan_hook == 2 && a.queued == 5);
		CHECK(at_tx_acct_residual(&a) == 0);
		at_tx_acct_orig(&a, 0);
		at_tx_acct_orig(&a, 0);
		at_tx_acct_orig(&a, 0xC0000001u);
		CHECK(a.orig_called == 3);
		CHECK(a.orig_ret0 == 2 && a.orig_ret_nz == 1);
		/* Depth gauge follows enqueue/drain, highwater
		 * is sticky. */
		at_tx_acct_enqueue(&a);
		at_tx_acct_enqueue(&a);
		CHECK(a.depth == 2 && a.depth_highwater == 5);
		at_tx_acct_drain(&a);
		at_tx_acct_drain(&a);
		CHECK(a.depth == 0);
		CHECK(at_tx_acct_residual(&a) == 0);
	}
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
