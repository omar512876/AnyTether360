// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 v7 SIMULATION harness (host-only, separate from test_core.c).
//
// Models three actors around the portable NAT core (nat.c):
//   TITLE  : Aurora/XNet stack, identity 192.168.1.213/24, gw+DNS
//            192.168.1.1, MAC 00:11:22:33:44:55 (test_core vectors).
//   ROUTER : 192.168.1.1 AA:BB:CC:DD:EE:01; LAN PC 192.168.1.100
//            AA:BB:CC:DD:EE:02 (FTP peer).
//   PHONE  : Samsung RNDIS NAT, gw/DNS 10.177.121.180
//            02:00:00:00:00:01, plugin lease 10.177.121.245,
//            own MAC 02:00:00:00:00:02. Phone model: a forwarded
//            frame gets a reply with src/dst IP+ports swapped,
//            SA=phone gw MAC, DA=own MAC (what phone NAT returns).
//
// CHECK  = behavior v6 already has; must pass.
// XCHECK = DESIRED v7 behavior; failure is counted as XFAIL (known
//          gap = v7 fix spec), unexpected pass as XPASS. Exit code
//          is nonzero only on CHECK failures, so this file can sit
//          next to test_core in CI while v7 is being built; each
//          XFAIL flipped to CHECK as its fix lands.
//
// Build (does not touch Makefile):
//   cc -std=c99 -Wall -Wextra -Werror -O2 -o /tmp/sim_v7
//      tests/sim_v7.c plugin/src/rndis.c plugin/src/eth.c
//      plugin/src/translate.c plugin/src/netstack_core.c
//      plugin/src/nat.c && /tmp/sim_v7
#include <stdio.h>
#include <string.h>
#include "../plugin/src/eth.h"
#include "../plugin/src/nat.h"
#include "../plugin/src/netstack_core.h"

static int checks, failures, xchecks, xfails, xpasses;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
	printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define XCHECK(name, cond) do { xchecks++; if (cond) { xpasses++; \
	printf("XPASS %s\n", name); } else { xfails++; \
	printf("XFAIL %s\n", name); } } while (0)

/* ---- fixed vectors (same identities as tests/test_core.c) ---- */
#define TITLE_IP  0xC0A801D5u /* 192.168.1.213 */
#define ROUTER_IP 0xC0A80101u /* 192.168.1.1   */
#define PC_IP     0xC0A80164u /* 192.168.1.100 */
#define PHONE_IP  0x0AB179F5u /* 10.177.121.245 */
#define PHONE_GW  0x0AB179B4u /* 10.177.121.180 */
static const uint8_t TITLE_MAC[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
static const uint8_t OWN_MAC[6]    = {0x0A,0x82,0x6B,0xA3,0xEB,0x70};
static const uint8_t GW_MAC[6]     = {0x26,0x46,0xB5,0xF2,0xAB,0xB2};
static const uint8_t ROUTER_MAC[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0x01};
static const uint8_t PC_MAC[6]     = {0xAA,0xBB,0xCC,0xDD,0xEE,0x02};
static const uint8_t BCAST[6]      = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

static void cfg_full(AtNatState *st)
{
	AtNatConfig c;
	memset(&c, 0, sizeof c);
	c.title_ip = TITLE_IP; c.title_mask = 0xFFFFFF00u;
	c.title_gw = ROUTER_IP; c.title_dns = ROUTER_IP;
	c.phone_ip = PHONE_IP; c.phone_gw = PHONE_GW;
	c.phone_dns = PHONE_GW; c.phone_mask = 0xFFFFFF00u;
	memcpy(c.title_mac, TITLE_MAC, 6);
	memcpy(c.own_mac, OWN_MAC, 6);
	memcpy(c.gw_mac, GW_MAC, 6);
	c.gw_mac_known = true;
	at_nat_init(st, &c);
}

/* ---- frame builder: Ethernet/IPv4, ihl=20, payload pattern ---- */
static uint32_t mk(uint8_t *buf, const uint8_t da[6], const uint8_t sa[6],
		   uint32_t src, uint32_t dst, uint8_t proto,
		   uint16_t sport, uint16_t dport, uint32_t plen)
{
	uint32_t total = 20 + 8 + plen, i;
	uint16_t c;
	memset(buf, 0, 14 + total);
	memcpy(buf, da, 6); memcpy(buf + 6, sa, 6);
	buf[12] = 0x08; buf[13] = 0x00;
	buf[14] = 0x45;
	buf[16] = (uint8_t)(total >> 8); buf[17] = (uint8_t)total;
	buf[22] = 64; buf[23] = proto;
	buf[26]=(uint8_t)(src>>24); buf[27]=(uint8_t)(src>>16);
	buf[28]=(uint8_t)(src>>8);  buf[29]=(uint8_t)src;
	buf[30]=(uint8_t)(dst>>24); buf[31]=(uint8_t)(dst>>16);
	buf[32]=(uint8_t)(dst>>8);  buf[33]=(uint8_t)dst;
	c = eth_ip_checksum(buf + 14, 20);
	buf[24] = (uint8_t)(c >> 8); buf[25] = (uint8_t)c;
	buf[34]=(uint8_t)(sport>>8); buf[35]=(uint8_t)sport;
	buf[36]=(uint8_t)(dport>>8); buf[37]=(uint8_t)dport;
	if (proto == 17) {
		uint32_t ul = 8 + plen;
		buf[38]=(uint8_t)(ul>>8); buf[39]=(uint8_t)ul;
	}
	if (proto == 1) { /* echo req: type/code, id=sport, seq=1 */
		buf[34]=8; buf[35]=0; buf[36]=0; buf[37]=0;
		buf[38]=(uint8_t)(sport>>8); buf[39]=(uint8_t)sport;
		buf[40]=0; buf[41]=1;
	}
	for (i = 0; i < plen; i++) buf[42 + i] = (uint8_t)(0xA0 + (i & 0x3F));
	return 14 + total;
}
static uint32_t be32at(const uint8_t *f, uint32_t off)
{
	return ((uint32_t)f[off]<<24)|((uint32_t)f[off+1]<<16)|
	       ((uint32_t)f[off+2]<<8)|f[off+3];
}
static uint16_t be16at(const uint8_t *f, uint32_t off)
{ return (uint16_t)(((uint16_t)f[off]<<8)|f[off+1]); }

/* Independent checksum verification (title/phone stack would drop
 * a bad one; this is the assertion v6 host tests mostly lacked). */
static uint32_t csum_add(uint32_t s, const uint8_t *p, uint32_t n)
{
	uint32_t i;
	for (i = 0; i + 1 < n; i += 2) s += be16at(p, i);
	if (n & 1) s += (uint32_t)p[n-1] << 8;
	return s;
}
static bool csum_zero(uint32_t s)
{
	while (s >> 16) s = (s & 0xFFFFu) + (s >> 16);
	return s == 0xFFFFu;
}
static bool ip_csum_ok(const uint8_t *f)
{
	uint32_t ihl = (uint32_t)(f[14] & 0x0F) * 4;
	return csum_zero(csum_add(0, f + 14, ihl));
}
static bool l4_csum_ok(const uint8_t *f) /* TCP/UDP/ICMP, ihl=20 */
{
	uint32_t total = be16at(f, 16), ihl = (uint32_t)(f[14]&0x0F)*4;
	uint32_t s;
	if (f[23] == 17 && be16at(f, 14+ihl+6) == 0) return true; /* none */
	s = csum_add(0, f + 26, 8);
	if (f[23] != 1) { s += f[23]; s += total - ihl; }
	else s = 0; /* ICMP: no pseudo-header */
	s = csum_add(s, f + 14 + ihl, total - ihl);
	return csum_zero(s);
}
static void fix_l4(uint8_t *f) /* give builder frames a valid L4 csum */
{
	uint32_t total = be16at(f, 16);
	uint32_t off = f[23]==6 ? 14+20+16 : f[23]==17 ? 14+20+6 : 14+20+2;
	uint32_t s;
	f[off]=0; f[off+1]=0;
	s = csum_add(0, f + 26, 8);
	if (f[23] != 1) { s += f[23]; s += total - 20; } else s = 0;
	s = csum_add(s, f + 34, total - 20);
	while (s >> 16) s = (s & 0xFFFFu) + (s >> 16);
	s = (~s) & 0xFFFFu; if (!s) s = 0xFFFFu;
	f[off]=(uint8_t)(s>>8); f[off+1]=(uint8_t)s;
}

/* Phone NAT model: reply to a forwarded frame. */
static uint32_t phone_reply(uint8_t *out, const uint8_t *fwd, uint32_t len)
{
	uint32_t src = be32at(fwd,26), dst = be32at(fwd,30);
	uint16_t sp = be16at(fwd,34), dp = be16at(fwd,36);
	uint32_t plen = len > 42 ? len - 42 : 0;
	uint32_t n = mk(out, OWN_MAC, GW_MAC, dst, src, fwd[23], dp, sp, plen);
	if (fwd[23] == 1) { /* echo reply, same id */
		out[34]=0; out[38]=fwd[38]; out[39]=fwd[39];
	}
	fix_l4(out);
	return n;
}
/* One title->internet round trip; asserts every rewrite. */
static void roundtrip(AtNatState *st, uint32_t dst, uint8_t proto,
		      uint16_t sport, uint16_t dport, uint32_t plen,
		      uint32_t wire_dst, uint32_t now)
{
	uint8_t f[1600], r[1600], rep[1600];
	uint32_t rlen = 0, n, rn;
	n = mk(f, ROUTER_MAC, TITLE_MAC, TITLE_IP, dst, proto, sport, dport, plen);
	fix_l4(f);
	CHECK(at_nat_outbound(st, f, n, true, now, rep, sizeof rep, &rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(memcmp(f, GW_MAC, 6) == 0);            /* DA -> phone gw */
	CHECK(memcmp(f+6, OWN_MAC, 6) == 0);         /* SA -> own      */
	CHECK(be32at(f,26) == PHONE_IP);             /* src -> lease   */
	CHECK(be32at(f,30) == wire_dst);             /* dst / redirect */
	if (proto != 1) {
		CHECK(be16at(f,34) == sport);        /* ports kept     */
		CHECK(be16at(f,36) == dport);
	}
	CHECK(ip_csum_ok(f)); CHECK(l4_csum_ok(f));
	rn = phone_reply(r, f, n);
	CHECK(at_nat_inbound(st, r, rn, now+1) == AT_NAT_RX_DELIVER);
	CHECK(memcmp(r, TITLE_MAC, 6) == 0);
	CHECK(be32at(r,26) == dst);                  /* src restored   */
	CHECK(be32at(r,30) == TITLE_IP);             /* dst restored   */
	if (proto != 1) {
		CHECK(be16at(r,34) == dport);
		CHECK(be16at(r,36) == sport);
	}
	CHECK(ip_csum_ok(r)); CHECK(l4_csum_ok(r));
}

/* S1: Ethernet-in, FTP/LAN untouched (byte-identical, no mapping). */
static void s1_ethernet_in_lan(void)
{
	AtNatState st; uint8_t f[1600], orig[1600], rep[512];
	uint32_t rlen, n;
	cfg_full(&st);
	/* FTP control PC->title is inbound LAN (not NAT's business);
	 * title->PC data/ACK must stay local and unmodified. */
	n = mk(f, PC_MAC, TITLE_MAC, TITLE_IP, PC_IP, 6, 21, 50000, 200);
	fix_l4(f); memcpy(orig, f, n);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	CHECK(memcmp(f, orig, n) == 0);
	CHECK(at_nat_mapping_count(&st) == 0);
	/* LAN UDP, LAN ICMP, LAN DNS to a LAN host that is NOT gw:
	 * v6 redirects any LAN :53 to phone (documented behavior). */
	n = mk(f, PC_MAC, TITLE_MAC, TITLE_IP, PC_IP, 17, 137, 137, 50);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	n = mk(f, PC_MAC, TITLE_MAC, TITLE_IP, PC_IP, 1, 0x2222, 0, 32);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	roundtrip(&st, 0xC0A80132u /*192.168.1.50 DNS*/, 17, 53111, 53,
		  29, PHONE_GW, 2000); /* redirected, src restored */
	CHECK(at_nat_mapping_count(&st) == 1);
}

/* S2: Ethernet-in identity racing (desired v7: don't poison the
 * router ARP cache / race router DHCP while wired link is up). */
static uint32_t mk_arp(uint8_t *f, uint16_t op, const uint8_t sha[6],
		       uint32_t spa, const uint8_t tha[6], uint32_t tpa)
{
	memset(f,0,42); memcpy(f,BCAST,6); memcpy(f+6,sha,6);
	f[12]=0x08; f[13]=0x06; f[15]=1; f[16]=0x08; f[18]=6; f[19]=4;
	f[20]=(uint8_t)(op>>8); f[21]=(uint8_t)op;
	memcpy(f+22,sha,6);
	f[28]=(uint8_t)(spa>>24);f[29]=(uint8_t)(spa>>16);
	f[30]=(uint8_t)(spa>>8);f[31]=(uint8_t)spa;
	memcpy(f+32,tha,6);
	f[38]=(uint8_t)(tpa>>24);f[39]=(uint8_t)(tpa>>16);
	f[40]=(uint8_t)(tpa>>8);f[41]=(uint8_t)tpa;
	return 42;
}
static void s2_ethernet_in_race(void)
{
	AtNatState st; uint8_t f[512], rep[512]; uint32_t rlen, n;
	cfg_full(&st);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	/* wired_down=false: desired LOCAL_ONLY (router answers). */
	CHECK(/* S2 R0 */
	       at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_LOCAL_ONLY);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0xAABBCCDDu,1,0,0);
	CHECK(/* S2 R0 */
	       at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_LOCAL_ONLY);
	/* wired_down=true: both MUST answer (the v6 fix). */
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(rlen==60 && rep[21]==2 && be32at(rep,28)==ROUTER_IP);
	CHECK(memcmp(rep+22,OWN_MAC,6)==0 && memcmp(rep,TITLE_MAC,6)==0);
	CHECK(be32at(rep,38)==TITLE_IP);
}

/* S3: hot pull round trips: DNS x3, TCP, UDP/NTP, ICMP, odd sizes. */
static void s3_hot_pull(void)
{
	AtNatState st; uint32_t plen;
	cfg_full(&st);
	roundtrip(&st, ROUTER_IP, 17, 53000, 53, 29, PHONE_GW, 10000);
	roundtrip(&st, 0x08080808u, 17, 53001, 53, 29, PHONE_GW, 11000); /* v7: all DNS redirected */
	roundtrip(&st, 0x01010101u, 6, 12345, 443, 100, 0x01010101u, 12000);
	roundtrip(&st, 0xA29F0401u, 17, 123, 123, 40, 0xA29F0401u, 13000);
	roundtrip(&st, 0x08080404u, 1, 0x1111, 0, 32, 0x08080404u, 14000);
	/* payload-size sweep incl. odd lengths + near-MTU */
	for (plen = 0; plen <= 64; plen++)
		roundtrip(&st, 0x08080808u, 17, 40000,
			  53, plen, PHONE_GW, 20000+plen);
	roundtrip(&st, 0x01010101u, 6, 23456, 443, 1400, 0x01010101u, 30000);
	roundtrip(&st, 0x01010101u, 6, 23457, 443, 1440, 0x01010101u, 31000);
	CHECK(at_nat_mapping_count(&st) <= AT_NAT_MAPPINGS);
}

/* S4: title DHCP lifecycle after pull. */
static uint32_t dhcp_opt(const uint8_t *rep, uint32_t len, uint8_t code,
			 uint32_t *val)
{
	uint32_t i = 14+20+8+240;
	while (i + 1 < len) {
		if (rep[i]==255) break;
		if (rep[i]==0) { i++; continue; }
		if (i+2+rep[i+1] > len) break;
		if (rep[i]==code && rep[i+1]>=4) { *val=be32at(rep,i+2); return 1; }
		if (rep[i]==code && rep[i+1]==1) { *val=rep[i+2]; return 1; }
		i += 2 + rep[i+1];
	}
	return 0;
}
static void s4_dhcp_lifecycle(void)
{
	AtNatState st; uint8_t f[512], rep[512]; uint32_t rlen, n, v;
	EthDhcpReply r;
	cfg_full(&st); st.cfg.title_ip=0; st.cfg.title_gw=0; st.cfg.title_dns=0;
	/* v7 bridge clean-boot: DISCOVER src 0 forwarded to phone,
	 * SA=own, DA=bcast, chaddr stays title MAC. */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x12345678u,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(memcmp(f,BCAST,6)==0 && memcmp(f+6,OWN_MAC,6)==0);
	CHECK(st.tx_dhcp_forwarded==1);
	/* Phone OFFER (chaddr=title) delivered inbound, yiaddr learned.
	 * Model phone offer by patching a discover into an offer. */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x12345678u,2,0,0);
	f[34]=0;f[35]=67;f[36]=0;f[37]=68;      /* 67->68 */
	f[26]=10;f[27]=177;f[28]=121;f[29]=180;  /* src phone gw */
	f[14+20+8]=2;                            /* BOOTP reply */
	f[14+20+8+16]=10;f[14+20+8+17]=177;     /* yiaddr .103 */
	f[14+20+8+18]=121;f[14+20+8+19]=103;
	CHECK(at_nat_inbound(&st,f,n,1500)==AT_NAT_RX_DELIVER);
	CHECK(memcmp(f,TITLE_MAC,6)==0);
	CHECK(st.cfg.title_phone_ip==0); /* OFFER tentative only v7.1 */
	CHECK(st.dhcp_tentative_ip==0x0AB17967u);
	CHECK(st.rx_dhcp_delivered==1);
	CHECK(st.rx_nat_delivered==0); /* OFFER never verified */
	/* Hot-pull renew: src=title_ip unicast -> local identity ACK */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x12345679u,3,TITLE_IP,ROUTER_IP);
	f[26]=192;f[27]=168;f[28]=1;f[29]=213;  /* src title */
	f[30]=192;f[31]=168;f[32]=1;f[33]=1;    /* dst router */
	{ uint16_t c=eth_ip_checksum(f+14,20); f[24]=0;f[25]=0;
	  c=eth_ip_checksum(f+14,20); f[24]=(uint8_t)(c>>8); f[25]=(uint8_t)c; }
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(eth_parse_dhcp_reply(rep,rlen,TITLE_MAC,0x12345679u,&r));
	CHECK(r.msgtype==5 && r.yiaddr==TITLE_IP && r.gateway==ROUTER_IP);
	CHECK(r.dns==ROUTER_IP && r.mask==0xFFFFFF00u);
	CHECK(dhcp_opt(rep,rlen,51,&v) && v==3600);
	CHECK(dhcp_opt(rep,rlen,54,&v) && v==ROUTER_IP);
	CHECK(ip_csum_ok(rep) && l4_csum_ok(rep));
	/* RELEASE(7)/DECLINE(4): desired NO answer (v6 offers!). */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x1234567Au,1,0,0);
	f[26]=192;f[27]=168;f[28]=1;f[29]=213;
	{ uint32_t i; for (i=0;i+2<n;i++) if (f[i]==53&&f[i+1]==1) f[i+2]=7; }
	CHECK(at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_FORWARD); /* v7.1 RELEASE forwarded, lease cleared */
	CHECK(st.dhcp_tentative_ip==0 && st.cfg.title_phone_ip==0);
	/* Foreign chaddr (another LAN host's discover mirrored):
	 * desired: do not answer with title identity. */
	n = eth_build_dhcp(f,sizeof f,PC_MAC,0x99999999u,1,0,0);
	XCHECK("S4 foreign-chaddr DHCP neither answered nor forwarded",
	       at_nat_outbound(&st,f,n,true,4000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_LOCAL_ONLY);
	/* Tiny reply buffer: no partial frame, counted, LOCAL/DROP. */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x12345678u,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,true,5000,rep,100,&rlen)
	      != AT_NAT_TX_REPLY_TO_TITLE && rlen==0);
}

/* S5: boot-only-phone (no Ethernet ever; identity unlearned). */
static void s5_boot_only_phone(void)
{
	AtNatState st; uint8_t f[512], rep[512]; uint32_t rlen, n;
	/* title_ip/gw/dns all unknown, phone known. */
	cfg_full(&st);
	st.cfg.title_ip=0; st.cfg.title_gw=0; st.cfg.title_dns=0;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0xB0070001u,1,0,0);
	/* DECISIVE: fresh DISCOVER has no option 50; v6 cannot answer
	 * (yiaddr unknown) -> title gets no config at all. Desired v7:
	 * answer with a phone-subnet identity or a synthetic preserved
	 * identity so Aurora comes up online boot-only-phone. */
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD); /* v7: phone DHCP answers */
	CHECK(memcmp(f+6,OWN_MAC,6)==0);
	/* REQUEST src 0 also bridge-forwarded. */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0xB0070002u,3,TITLE_IP,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	/* ARP learn: sender becomes title_ip; gw=.254 not learned
	 * (only .1/DNS accepted) -> no proxy for .254. */
	cfg_full(&st); st.cfg.title_ip=0; st.cfg.title_gw=0; st.cfg.title_dns=0;
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,0xC0A801FEu /*.254*/);
	XCHECK("S5 ARP proxy for non-.1 gateway 192.168.1.254",
	       at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(st.cfg.title_ip==TITLE_IP); /* sender learned */
	/* ACD probe: sender 0.0.0.0 who-has title_ip: no proxy, no learn */
	cfg_full(&st); st.cfg.title_ip=0;
	n = mk_arp(f,1,TITLE_MAC,0,BCAST,TITLE_IP);
	XCHECK("S5 ACD probe for LAN IP not forwarded to phone",
	       at_nat_outbound(&st,f,n,true,4000,rep,sizeof rep,&rlen)
	       == AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.cfg.title_ip==0);
	/* Gratuitous ARP / ARP reply / who-has LAN peer: local only */
	cfg_full(&st);
	n = mk_arp(f,2,TITLE_MAC,TITLE_IP,ROUTER_MAC,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,true,5000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,PC_IP);
	CHECK(at_nat_outbound(&st,f,n,true,5000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
}

/* S6: gw/dns unlearned, title known. */
static void s6_unlearned_gw_dns(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n, rn;
	cfg_full(&st); st.cfg.title_gw=0; st.cfg.title_dns=0;
	st.cfg.title_gw_mac_known=false;
	memset(st.cfg.title_gw_mac,0,6);
	/* DNS to 192.168.1.1 still redirected (LAN :53 rule) and the
	 * query teaches title_dns+title_gw. */
	roundtrip(&st, ROUTER_IP, 17, 53000, 53, 29, PHONE_GW, 1000);
	CHECK(st.cfg.title_dns==ROUTER_IP && st.cfg.title_gw==ROUTER_IP && st.cfg.title_gw_assumed); /* resolver not promoted to gw; .1 assumed */
	/* TCP first (no DNS): gw assumed .1, gw MAC learned from DA. */
	cfg_full(&st); st.cfg.title_gw=0; st.cfg.title_dns=0;
	st.cfg.title_gw_mac_known=false;
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,20);
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(st.cfg.title_gw==ROUTER_IP); /* .1 assumption, counted */
	CHECK(!st.cfg.title_gw_mac_known); /* R7 off-LAN DA rejected */
	rn = phone_reply(r,f,n);
	CHECK(at_nat_inbound(&st,r,rn,2000)==AT_NAT_RX_DELIVER);
	CHECK(memcmp(r+6,OWN_MAC,6)==0); /* R7 SA own until dst=gw teaches */
	/* Public DNS 8.8.8.8 first: learned as title_dns, gw stays
	 * unknown until off-LAN DA teaches .1 assumption. */
	cfg_full(&st); st.cfg.title_gw=0; st.cfg.title_dns=0;
	/* learn() runs before redirect decision: first query to
	 * 8.8.8.8 teaches title_dns=8.8.8.8, then dst==title_dns
	 * redirects it to phone DNS anyway. Reply src restored, so
	 * it works, but explicit public DNS is silently hijacked. */
	roundtrip(&st, 0x08080808u, 17, 53000, 53, 29, PHONE_GW, 1000);
	CHECK(st.cfg.title_dns==0x08080808u);
	CHECK(st.tx_dns_redirected>=1); /* v7 deliberate: all DNS via phone */
}

/* S7: replug / phone lease change mid-session. */
static void s7_replug_lease_change(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n;
	cfg_full(&st);
	roundtrip(&st, 0x01010101u, 6, 12345, 443, 20, 0x01010101u, 1000);
	/* Phone replug: new lease 10.177.121.103, same gw. */
	at_nat_set_phone(&st, 0x0AB17967u, PHONE_GW, PHONE_GW,
			 0xFFFFFF00u, OWN_MAC, GW_MAC, true);
	/* Reply to OLD lease: dropped (not_for_us). */
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,12345,20); fix_l4(r);
	XCHECK("S7 reply to old phone lease dropped after lease change",
	       at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	/* Next outbound reuses mapping, wire src = new lease: the
	 * server sees a new src IP mid-TCP -> RST/timeout in reality.
	 * Desired v7: flush mappings on lease change so title stack
	 * fails fast / reconnects, or at least count+log it. */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,20);
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(be32at(f,26)==0x0AB17967u);
	XCHECK("S7 mappings flushed on phone lease change",
	       at_nat_mapping_count(&st)==1 && st.tx_map_created>=2);
	/* Ethernet replug: LAN FTP works again, NAT state harmless. */
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,PC_IP,6,21,50000,100); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,false,4000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	/* Phone gone entirely: off-LAN drops counted, LAN unaffected */
	at_nat_set_phone(&st,0,0,0,0,OWN_MAC,GW_MAC,false);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12346,443,20);
	CHECK(at_nat_outbound(&st,f,n,true,5000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_DROP && st.tx_drop_no_phone>=1);
}

/* S8: checksum-offload traps. */
static void s8_checksum_offload(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n, rn, mode;
	cfg_full(&st);
	for (mode = 0; mode < 4; mode++) {
		/* TCP csum: 0 / pseudo-only-ish / garbage / correct */
		n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,
		       (uint16_t)(20000+mode),443,33);
		if (mode==0) { f[50]=0; f[51]=0; }
		if (mode==1) { f[50]=0x12; f[51]=0x34; }
		if (mode==2) { f[50]=0xFF; f[51]=0xFF; }
		if (mode==3) fix_l4(f);
		CHECK(at_nat_outbound(&st,f,n,true,1000+mode,rep,
				      sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
		CHECK(ip_csum_ok(f) && l4_csum_ok(f)); /* recomputed */
		rn = phone_reply(r,f,n);
		r[50]=0; r[51]=0; /* inbound offload-zero TCP */
		CHECK(at_nat_inbound(&st,r,rn,2000+mode)==AT_NAT_RX_DELIVER);
		CHECK(l4_csum_ok(r));
		/* UDP csum zero stays zero (legal IPv4, phone accepts);
		 * garbage UDP csum is recomputed. */
		n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080808u,17,
		       (uint16_t)(21000+mode),53,29);
		if (mode==0) { f[40]=0; f[41]=0; }
		else if (mode==3) fix_l4(f);
		else { f[40]=0xAB; f[41]=0xCD; }
		CHECK(at_nat_outbound(&st,f,n,true,3000+mode,rep,
				      sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
		CHECK(l4_csum_ok(f));
		if (mode==0) CHECK(be16at(f,40)==0); /* preserved */
		/* IP header csum garbage recomputed both ways */
		n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080404u,1,
		       (uint16_t)(0x3000+mode),0,32);
		f[24]=0xDE; f[25]=0xAD; fix_l4(f);
		CHECK(at_nat_outbound(&st,f,n,true,4000+mode,rep,
				      sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
		CHECK(ip_csum_ok(f));
	}
}

/* S9: fragments + ICMP errors. */
static void s9_fragments_icmp_err(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n;
	cfg_full(&st);
	/* DF set: forwarded. MF / offset: dropped+counted. */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,100);
	f[20]=0x40; fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	/* v7: MF first fragment forwarded (mapping+ip_id recorded);
	 * matching non-first fragment forwarded via ip_id lookup;
	 * orphan non-first fragment dropped+counted. */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12346,443,100);
	f[18]=0xBE; f[19]=0xEF; f[20]=0x20; fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD && be32at(f,26)==PHONE_IP);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,0,0,100);
	f[18]=0xBE; f[19]=0xEF; f[21]=0x01; /* offset, same ip_id */
	CHECK(at_nat_outbound(&st,f,n,true,1100,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD && st.tx_frag_forwarded>=1);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12347,443,100);
	f[18]=0x12; f[19]=0x34; f[21]=0x01; /* orphan ip_id */
	CHECK(at_nat_outbound(&st,f,n,true,1200,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_DROP && st.tx_drop_fragment>=1);
	/* Inbound 2nd fragment (no L4 header): desired counted drop,
	 * never accidental mapping match on payload-as-ports. */
	roundtrip(&st, 0x01010101u, 6, 12400, 443, 20, 0x01010101u, 2000);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,12400,100);
	r[21]=0xB9; /* offset */
	XCHECK("S9 inbound fragment dropped",
	       at_nat_inbound(&st,r,n,3000)==AT_NAT_RX_DROP);
	/* ICMP dest-unreachable from phone gw about a NAT flow:
	 * embedded original header still says phone_ip; v6 matches
	 * only echo-id mappings, so it drops. Desired: translate
	 * embedded header + deliver (Aurora PMTU/error visibility). */
	n = mk(r,OWN_MAC,GW_MAC,PHONE_GW,PHONE_IP,1,0,0,56);
	r[34]=3; r[35]=3; /* port unreachable */
	{ uint8_t *e=r+42; /* embedded original IP+8 */
	  memset(e,0,28); e[0]=0x45; e[2]=0; e[3]=48; e[8]=64; e[9]=6;
	  e[12]=10;e[13]=177;e[14]=121;e[15]=245;   /* phone lease */
	  e[16]=1;e[17]=1;e[18]=1;e[19]=1;          /* remote */
	  e[20]=0x30;e[21]=0x70;                    /* 12400 */
	  e[22]=0x01;e[23]=0xBB; }                  /* 443 */
	CHECK(at_nat_inbound(&st,r,n,4000)==AT_NAT_RX_DELIVER);
	CHECK(be32at(r,30)==TITLE_IP);       /* outer dst */
	CHECK(be32at(r,42+12)==TITLE_IP);    /* embedded src */
	CHECK(be32at(r,42+16)==0x01010101u); /* embedded dst */
	CHECK(st.rx_icmp_error_delivered>=1);
	/* TTL=1 outbound: forwarded; phone will ICMP-expire it. */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12348,443,20);
	f[22]=1; fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,5000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
}

/* S10: port collisions. */
static void s10_port_collision(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n, rn;
	cfg_full(&st);
	/* Same local port, different remotes: fine (key includes remote) */
	roundtrip(&st, 0x08080808u, 17, 53000, 53, 29, PHONE_GW, 1000);
	/* same local port, second DNS server: both redirect to same
	 * wire tuple -> v7 remaps wire port (checked manually in
	 * collision scenario below); use fresh port here. */
	roundtrip(&st, 0x08080404u, 17, 53002, 53, 29, PHONE_GW, 2000);
	/* TCP+UDP same port, ICMP id == UDP port: fine */
	roundtrip(&st, 0x01010101u, 6, 53000, 443, 20, 0x01010101u, 3000);
	roundtrip(&st, 0x08080404u, 1, 53000, 0, 32, 0x08080404u, 4000);
	/* COLLISION: DNS to router (wire dst rewritten to PHONE_GW)
	 * and DNS directly to PHONE_GW, same local port 53000.
	 * Two mappings, identical wire tuple; inbound matches first
	 * only -> second flow's reply src restored to ROUTER_IP
	 * (wrong). Desired v7: remap local port on wire collision. */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53000,53,29);
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD && be32at(f,30)==PHONE_GW);
	n = mk(f,GW_MAC,TITLE_MAC,TITLE_IP,PHONE_GW,17,53000,53,29);
	/* src title, dst phone gw: LAN? no (off /24) -> NAT forward */
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(at_nat_mapping_count(&st)==2);
	rn = phone_reply(r,f,n); /* reply from PHONE_GW:53 */
	CHECK(at_nat_inbound(&st,r,rn,3000)==AT_NAT_RX_DELIVER);
	XCHECK("S10 DNS wire-collision reply src = PHONE_GW (not router)",
	       be32at(r,26)==PHONE_GW);
}

/* S11: mapping expiry / table full / clock wrap. */
static void s11_expiry_full(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n, rn, i;
	cfg_full(&st);
	roundtrip(&st, 0x01010101u, 6, 12345, 443, 20, 0x01010101u, 100000);
	/* v7 per-proto: TCP mapping survives 120 s, expires >1 h */
	at_nat_expire(&st, 100000+120002);
	CHECK(at_nat_mapping_count(&st)==1);
	at_nat_expire(&st, 100000+3600002);
	CHECK(at_nat_mapping_count(&st)==0);
	/* Inbound after expiry: dropped even though TCP still open */
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,4000000)==AT_NAT_RX_DROP);
	/* Wrap: create near 2^32, expire across wrap */
	cfg_full(&st);
	roundtrip(&st, 0x01010101u, 6, 12345, 443, 20, 0x01010101u,
		  0xFFFF0000u);
	at_nat_expire(&st, 0xFFFF0000u+120002u);
	CHECK(at_nat_mapping_count(&st)==1);
	at_nat_expire(&st, 0xFFFF0000u+3600002u);
	CHECK(at_nat_mapping_count(&st)==0);
	/* Fill 64, 65th fresh flow dropped+counted; after 11 s idle
	 * the oldest is evicted and the new flow succeeds. */
	cfg_full(&st);
	for (i = 0; i < AT_NAT_MAPPINGS; i++) {
		n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080808u,17,
		       (uint16_t)(30000+i),53,29); fix_l4(f);
		CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
		      == AT_NAT_TX_FORWARD);
	}
	CHECK(at_nat_mapping_count(&st)==AT_NAT_MAPPINGS);
	/* v7: full table evicts LRU instead of dropping new flow */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080808u,17,39999,53,29);
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(at_nat_mapping_count(&st)==AT_NAT_MAPPINGS);
	CHECK(st.tx_map_evicted>=1);
	(void)rn;
}

/* S12: broadcast/multicast/non-IP/other-proto. */
static void s12_bcast_mcast(void)
{
	AtNatState st; uint8_t f[512], rep[512]; uint32_t rlen, n;
	cfg_full(&st);
	/* NetBIOS bcast, directed bcast, mDNS, SSDP: local only */
	n = mk(f,BCAST,TITLE_MAC,TITLE_IP,0xFFFFFFFFu,17,137,137,50);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	n = mk(f,BCAST,TITLE_MAC,TITLE_IP,0xC0A801FFu,17,137,137,50);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	{ static const uint8_t mdns[6]={0x01,0x00,0x5E,0x00,0x00,0xFB};
	  n = mk(f,mdns,TITLE_MAC,TITLE_IP,0xE00000FBu,17,5353,5353,50);
	  CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
		== AT_NAT_TX_LOCAL_ONLY); }
	/* IPv6 ethertype, VLAN tag, PPPoE: local only, never phone */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,20);
	f[12]=0x86; f[13]=0xDD;
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY && st.tx_non_ip>=1);
	f[12]=0x81; f[13]=0x00;
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	/* v7 generic proto GRE(47): NAT by proto+remote, ports 0 */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,47,0,0,20);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD && be32at(f,26)==PHONE_IP);
	CHECK(st.tx_generic_proto>=1);
	/* Other-src spoofed SA: local only, not NATed/relearned */
	n = mk(f,ROUTER_MAC,ROUTER_MAC,0xC0A80199u,0x01010101u,6,12345,443,20);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY && st.tx_drop_other_src>=1);
	/* Src 0.0.0.0 non-DHCP: local only */
	n = mk(f,BCAST,TITLE_MAC,0,0xFFFFFFFFu,17,68,67,10);
	XCHECK("S12 truncated DHCP (10B payload) not bridge-forwarded",
	       at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	       != AT_NAT_TX_FORWARD);
	CHECK(at_nat_mapping_count(&st)==1); /* GRE mapping only */
}

/* S13: inbound unsolicited/spoofed/plugin-own traffic. */
static void s13_inbound_guards(void)
{
	AtNatState st; uint8_t r[512]; uint32_t n;
	cfg_full(&st);
	roundtrip(&st, 0x01010101u, 6, 12345, 443, 20, 0x01010101u, 1000);
	/* wrong remote ip / port / proto: drop */
	n = mk(r,OWN_MAC,GW_MAC,0x01010102u,PHONE_IP,6,443,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,444,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,17,443,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	/* dst = phone gw / other phone host / title router IP: drop
	 * (other-phone-host currently DELIVERED as title-on-phone-
	 * subnet guess; desired: only if title_phone_ip matches). */
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_GW,6,443,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,0x0AB17963u,6,443,12345,20);
	fix_l4(r);
	XCHECK("S13 inbound to other phone host not delivered to title",
	       at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,TITLE_IP,6,443,12345,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	/* phone DHCP offer (plugin lease) not delivered to title */
	n = eth_build_dhcp(r,sizeof r,OWN_MAC,0x5555u,1,0,0);
	r[34]=0;r[35]=67;r[36]=0;r[37]=68; /* server->client ports */
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	/* ARP from phone: drop (plugin stack handles) */
	n = mk_arp(r,2,GW_MAC,PHONE_GW,OWN_MAC,PHONE_IP);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
}

/* S14: fuzz — truncations + deterministic mutations. Invariants:
 * no crash, action in enum, reply_len<=cap, FORWARD implies valid
 * checksums + src=lease + DA=gw, DELIVER implies dst=title_ip. */
static uint32_t lcg_state = 0xC0FFEE11u;
static uint32_t lcg(void)
{ lcg_state = lcg_state*1664525u + 1013904223u; return lcg_state >> 8; }
static void s14_fuzz(void)
{
	AtNatState st; uint8_t base[512], f[512], rep[512];
	uint32_t blen, len, i, rlen, act;
	cfg_full(&st);
	blen = mk(base,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53000,53,29);
	fix_l4(base);
	for (len = 0; len <= blen; len++) {
		memcpy(f,base,blen);
		act = at_nat_outbound(&st,f,len,true,1000,rep,sizeof rep,&rlen);
		CHECK(act<=AT_NAT_TX_DROP && rlen<=sizeof rep);
		memcpy(f,base,blen);
		act = at_nat_inbound(&st,f,len,1000);
		CHECK(act<=AT_NAT_RX_DELIVER);
		{ AtFrameInfo fi; (void)at_frame_classify(f,len,&fi); checks++; }
	}
	/* DHCP + ARP truncation sweeps */
	blen = eth_build_dhcp(base,sizeof base,TITLE_MAC,0x12345678u,1,0,0);
	for (len = 0; len <= blen; len += 7) {
		memcpy(f,base,blen);
		act = at_nat_outbound(&st,f,len,true,1000,rep,sizeof rep,&rlen);
		CHECK(act<=AT_NAT_TX_DROP && rlen<=sizeof rep);
		if (act==AT_NAT_TX_REPLY_TO_TITLE) CHECK(rlen>=42);
	}
	blen = mk_arp(base,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	for (len = 0; len <= blen; len++) {
		memcpy(f,base,blen);
		act = at_nat_outbound(&st,f,len,true,1000,rep,sizeof rep,&rlen);
		CHECK(act<=AT_NAT_TX_DROP);
	}
	/* Mutations of a valid DNS frame: header fields + options */
	blen = mk(base,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53000,53,29);
	fix_l4(base);
	for (i = 0; i < 2000; i++) {
		uint32_t off = lcg() % 60, val = lcg() & 0xFF;
		memcpy(f,base,blen);
		f[off] = (uint8_t)val;
		act = at_nat_outbound(&st,f,blen,true,1000+i,rep,
				      sizeof rep,&rlen);
		CHECK(act<=AT_NAT_TX_DROP && rlen<=sizeof rep);
		if (act==AT_NAT_TX_FORWARD) {
			CHECK(be32at(f,26)==PHONE_IP);
			CHECK(memcmp(f,GW_MAC,6)==0);
			CHECK(ip_csum_ok(f));
		}
		memcpy(f,base,blen); f[off]=(uint8_t)val;
		act = at_nat_inbound(&st,f,blen,1000+i);
		CHECK(act<=AT_NAT_RX_DELIVER);
		if (act==AT_NAT_RX_DELIVER) CHECK(be32at(f,30)==TITLE_IP);
	}
	/* Targeted malformed vectors */
	{
		static const struct { uint32_t off; uint8_t val; } bad[] = {
			{14,0x65},{14,0x44},{14,0x4F},{14,0x40}, /* ver/ihl */
			{16,0x00},{17,0x05},                     /* total<ihl */
			{23,0},{23,255},                         /* proto */
		};
		for (i = 0; i < sizeof bad/sizeof bad[0]; i++) {
			blen = mk(base,ROUTER_MAC,TITLE_MAC,TITLE_IP,
				  0x01010101u,6,12345,443,20); fix_l4(base);
			base[bad[i].off]=bad[i].val;
			act = at_nat_outbound(&st,base,blen,true,1000,rep,
					      sizeof rep,&rlen);
			CHECK(act!=AT_NAT_TX_REPLY_TO_TITLE);
			if (act==AT_NAT_TX_FORWARD)
				CHECK(be32at(base,26)==PHONE_IP);
		}
	}
	/* IHL with options (ihl=24): round trip must keep options */
	{
		uint8_t g[512]; uint32_t total = 24+8+20, k;
		memset(g,0,14+total);
		memcpy(g,ROUTER_MAC,6); memcpy(g+6,TITLE_MAC,6);
		g[12]=0x08; g[14]=0x46;
		g[16]=(uint8_t)(total>>8); g[17]=(uint8_t)total;
		g[22]=64; g[23]=6;
		g[26]=192;g[27]=168;g[28]=1;g[29]=213;
		g[30]=1;g[31]=1;g[32]=1;g[33]=1;
		g[34]=0x07;g[35]=0x04;g[36]=0;g[37]=0; /* NOP options */
		g[38]=0x30;g[39]=0x39;g[40]=0x01;g[41]=0xBB; /* 12345->443 */
		for (k=0;k<20;k++) g[46+k]=(uint8_t)(0xA0+k);
		{ uint16_t c=eth_ip_checksum(g+14,24);
		  g[24]=(uint8_t)(c>>8); g[25]=(uint8_t)c; }
		cfg_full(&st);
		CHECK(at_nat_outbound(&st,g,14+total,true,1000,rep,
				      sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
		CHECK(be32at(g,26)==PHONE_IP && ip_csum_ok(g));
		CHECK(g[34]==0x07 && g[35]==0x04); /* options preserved */
	}
	/* Ethernet padding: total_len < frame len forwarded intact */
	cfg_full(&st);
	blen = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,20);
	fix_l4(f); memset(f+blen,0,18);
	CHECK(at_nat_outbound(&st,f,blen+18,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
}

/* S15: v7 features landed in parallel (MSS clamp, assumed gw/dns
 * seeding, ARP/DHCP bridge, title-on-phone-subnet L2 path). */
static void s15_v7_features(void)
{
	AtNatState st; uint8_t f[512], rep[512], r[512];
	uint32_t rlen, n, rn;
	/* MSS clamp: SYN with MSS 1460 -> 1360, csum still valid.
	 * Builder TCP header is 8B; craft 20B header + MSS option. */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,12345,443,24);
	/* payload area doubles as TCP hdr bytes 8..31 */
	f[38]=0;f[39]=0;f[40]=0;f[41]=1;      /* seq */
	f[42]=0;f[43]=0;f[44]=0;f[45]=0;      /* ack */
	f[46]=0x60;                            /* data offset 24 */
	f[47]=0x02;                            /* SYN */
	f[54]=0x02;f[55]=0x04;f[56]=0x05;f[57]=0xB4; /* MSS 1460 */
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(be16at(f,56)==1360 && st.tx_mss_clamped>=1);
	CHECK(l4_csum_ok(f));
	/* Assumed gw/dns seeding: learn title_ip from LAN FTP frame,
	 * gw/dns become .1 assumed; ARP who-has .1 proxied+counted. */
	cfg_full(&st); st.cfg.title_ip=0; st.cfg.title_gw=0; st.cfg.title_dns=0;
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,PC_IP,6,21,50000,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.cfg.title_ip==TITLE_IP && st.cfg.title_gw==ROUTER_IP);
	CHECK(st.cfg.title_gw_assumed && st.cfg.title_dns_assumed);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_REPLY_TO_TITLE);
	XCHECK("S15 assumed-gw ARP proxy counter increments",
	       st.tx_arp_proxy_assumed_gw>=1);
	/* Observed DNS overwrites assumed dns (not assumed gw). */
	roundtrip(&st, 0x08080808u, 17, 53000, 53, 29, PHONE_GW, 3000);
	CHECK(st.cfg.title_dns==0x08080808u && !st.cfg.title_dns_assumed);
	/* Title on phone subnet (bridge lease .103): ARP who-has
	 * phone gw forwarded SA=own; reply delivered DA=title. */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = mk_arp(f,1,TITLE_MAC,0x0AB17967u,BCAST,PHONE_GW);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD && memcmp(f+6,OWN_MAC,6)==0);
	CHECK(st.tx_arp_forwarded>=1);
	n = mk_arp(r,2,GW_MAC,PHONE_GW,OWN_MAC,0x0AB17967u);
	memcpy(r,OWN_MAC,6);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DELIVER);
	CHECK(memcmp(r,TITLE_MAC,6)==0 && st.rx_arp_delivered>=1);
	/* Title phone-subnet TCP: L2 translation only, IPs untouched */
	n = mk(f,GW_MAC,TITLE_MAC,0x0AB17967u,0x01010101u,6,12345,443,20);
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen)
	      == AT_NAT_TX_FORWARD);
	CHECK(be32at(f,26)==0x0AB17967u && be32at(f,30)==0x01010101u);
	CHECK(memcmp(f,GW_MAC,6)==0 && memcmp(f+6,OWN_MAC,6)==0);
	rn = phone_reply(r,f,n);
	CHECK(at_nat_inbound(&st,r,rn,4000)==AT_NAT_RX_DELIVER);
	CHECK(be32at(r,30)==0x0AB17967u && memcmp(r,TITLE_MAC,6)==0);
	/* DNS redirect counter increments exactly once per query */
	cfg_full(&st);
	roundtrip(&st, ROUTER_IP, 17, 53000, 53, 29, PHONE_GW, 1000);
	CHECK(st.tx_dns_redirected==1 && st.tx_dns>=1);
}

/* S16: v7.1 wave-2 regressions */
static uint32_t mk_dhcp_reply(uint8_t *f, uint32_t xid, uint8_t msg,
			      uint32_t yi, uint32_t src)
{
	uint32_t n = eth_build_dhcp(f, 512, TITLE_MAC, xid, msg, 0, 0);
	f[34]=0;f[35]=67;f[36]=0;f[37]=68;
	f[26]=(uint8_t)(src>>24);f[27]=(uint8_t)(src>>16);
	f[28]=(uint8_t)(src>>8);f[29]=(uint8_t)src;
	f[14+20+8]=2;
	f[14+20+8+16]=(uint8_t)(yi>>24);f[14+20+8+17]=(uint8_t)(yi>>16);
	f[14+20+8+18]=(uint8_t)(yi>>8);f[14+20+8+19]=(uint8_t)yi;
	return n;
}
static void s16_wave2(void)
{
	AtNatState st; uint8_t f[1600], rep[512], r[1600];
	uint32_t rlen, n, i;
	/* P0-3/P0-4 bridge despite identity, broadcast flag, xid track */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x11112222u,1,0,0);
	f[14+20+8+10]=0; f[14+20+8+11]=0; /* clear bcast flag */
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK((f[14+20+8+10]&0x80)!=0);
	CHECK(st.dhcp_xid_outstanding==0x11112222u);
	CHECK(st.tx_dhcp_bridge>=1);
	/* REQUEST selecting phone forwarded despite LAN identity */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x11112223u,3,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_outbound(&st,f,n,true,1100,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	/* INFORM not forwarded */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x11112224u,1,0,0);
	{ uint32_t k; for(k=0;k+2<n;k++) if(f[k]==53&&f[k+1]==1) f[k+2]=8; }
	f[26]=192;f[27]=168;f[28]=1;f[29]=213;
	CHECK(at_nat_outbound(&st,f,n,true,1200,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	/* inbound DHCP auth: bad src/xid/yiaddr/op rejected, ACK sets */
	cfg_full(&st); st.dhcp_xid_outstanding=0x2222;
	n = mk_dhcp_reply(f,0x2222,5,0x0AB17967u,0xC0A80101u);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DROP && st.rx_dhcp_reject>=1);
	n = mk_dhcp_reply(f,0x9999,5,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DROP);
	n = mk_dhcp_reply(f,0x2222,5,PHONE_IP,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DROP && st.dhcp_collapse>=1);
	n = mk_dhcp_reply(f,0x2222,5,0xC0A80164u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DROP);
	n = mk_dhcp_reply(f,0x2222,6,0,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DELIVER && st.rx_nat_delivered==0);
	n = mk_dhcp_reply(f,0x2222,2,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DELIVER);
	CHECK(st.cfg.title_phone_ip==0 && st.dhcp_tentative_ip==0x0AB17967u);
	CHECK(st.rx_nat_delivered==0);
	n = mk_dhcp_reply(f,0x2222,5,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,1000)==AT_NAT_RX_DELIVER);
	CHECK(st.cfg.title_phone_ip==0x0AB17967u && st.rx_nat_delivered==1);
	/* ARP own_mac identity: outbound payload, inbound who-has answer */
	n = mk_arp(f,1,TITLE_MAC,0x0AB17967u,BCAST,PHONE_GW);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(memcmp(f+6,OWN_MAC,6)==0 && memcmp(f+22,OWN_MAC,6)==0);
	n = mk_arp(r,1,GW_MAC,PHONE_GW,OWN_MAC,0x0AB17967u);
	memcpy(r,OWN_MAC,6);
	CHECK(at_nat_inbound(&st,r,n,2100)==AT_NAT_RX_DELIVER);
	CHECK(st.rx_arp_req_answered>=1 && r[21]==2);
	CHECK(memcmp(r+22,OWN_MAC,6)==0 && be32at(r,28)==0x0AB17967u);
	CHECK(memcmp(r,GW_MAC,6)==0); /* DA phone sender: shell TXes */
	/* lease X->0->Y flush + session end clear */
	cfg_full(&st);
	roundtrip(&st,0x01010101u,6,13000,443,20,0x01010101u,1000);
	st.cfg.title_phone_ip=0x0AB17967u;
	at_nat_set_phone(&st,0,0,0,0,OWN_MAC,GW_MAC,false);
	CHECK(at_nat_mapping_count(&st)==0 && st.cfg.title_phone_ip==0);
	at_nat_set_phone(&st,0x0AB17968u,PHONE_GW,PHONE_GW,0xFFFFFF00u,OWN_MAC,GW_MAC,true);
	CHECK(at_nat_mapping_count(&st)==0);
	at_nat_session_end(&st);
	CHECK(st.cfg.phone_ip==0 && st.cfg.title_phone_ip==0);
	/* identity validation */
	CHECK(at_nat_identity_valid(TITLE_IP,ROUTER_IP,ROUTER_IP,PHONE_IP,0xFFFFFF00u));
	CHECK(!at_nat_identity_valid(0x0AB17967u,0,0,PHONE_IP,0xFFFFFF00u));
	CHECK(!at_nat_identity_valid(0xA9FE0101u,0,0,0,0));
	CHECK(!at_nat_identity_valid(0x08080808u,0,0,0,0));
	CHECK(at_nat_identity_valid(TITLE_IP,0xC0A80201u,0,0,0)); /* R8 /16 gw */
	/* learn poisoning: LAN peer ARP, public src, DNS other src */
	cfg_full(&st);
	n = mk_arp(f,1,PC_MAC,PC_IP,BCAST,ROUTER_IP);
	at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	CHECK(st.cfg.title_ip==TITLE_IP);
	n = mk(f,ROUTER_MAC,TITLE_MAC,0x08080808u,0x01010101u,6,14000,443,20);
	at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	CHECK(st.cfg.title_ip==TITLE_IP);
	cfg_full(&st); st.cfg.title_dns=0; st.cfg.title_dns_assumed=false;
	n = mk(f,ROUTER_MAC,PC_MAC,PC_IP,0x09090909u,17,53000,53,20);
	at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	CHECK(st.cfg.title_dns!=0x09090909u);
	/* overlap: LAN TCP local, not phone */
	cfg_full(&st);
	st.cfg.phone_ip=0xC0A801F5u; st.cfg.phone_gw=ROUTER_IP;
	at_nat_set_phone(&st,0xC0A801F5u,ROUTER_IP,ROUTER_IP,0xFFFFFF00u,OWN_MAC,GW_MAC,true);
	CHECK(st.subnet_overlap);
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,PC_IP,6,21,50000,100); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	/* MSS SYN-ACK inbound + L2 SYN */
	cfg_full(&st);
	roundtrip(&st,0x01010101u,6,15000,443,20,0x01010101u,1000);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,15000,24);
	r[46]=0x60; r[47]=0x12; /* SYN+ACK, hdr 24 */
	r[54]=2;r[55]=4;r[56]=0x05;r[57]=0xB4; fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DELIVER);
	CHECK(be16at(r,56)==1360);
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = mk(f,GW_MAC,TITLE_MAC,0x0AB17967u,0x01010101u,6,15001,443,24);
	f[46]=0x60; f[47]=0x02; f[54]=2;f[55]=4;f[56]=0x05;f[57]=0xB4; fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(be16at(f,56)==1360);
	/* short TCP inbound drop (no OOB write), port0 outbound drop */
	cfg_full(&st);
	roundtrip(&st,0x01010101u,6,16000,443,20,0x01010101u,1000);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,16000,0);
	/* total ihl+8: short TCP */
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DROP);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,0,443,20);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_DROP);
	/* ICMP csum recompute outbound */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080404u,1,0x2222,0,32);
	f[36]=0x12; f[37]=0x34; /* corrupt csum */
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(l4_csum_ok(f));
	/* DNS SA restored when gw mac unknown */
	cfg_full(&st); st.cfg.title_gw_mac_known=false;
	memset(st.cfg.title_gw_mac,0,6);
	roundtrip(&st,ROUTER_IP,17,53100,53,29,PHONE_GW,1000);
	/* (roundtrip checks deliver; SA check explicit below) */
	cfg_full(&st); st.cfg.title_gw_mac_known=false;
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53101,53,29); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	{ uint32_t rn2 = phone_reply(r,f,n);
	  st.cfg.title_gw_mac_known=false;
	  CHECK(at_nat_inbound(&st,r,rn2,2000)==AT_NAT_RX_DELIVER);
	  CHECK(memcmp(r+6,OWN_MAC,6)==0); }
	/* eviction prefers UDP over live TCP */
	cfg_full(&st);
	for (i=0;i<255;i++) {
		n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,17,
		       (uint16_t)(20000+i),123,20); fix_l4(f);
		at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	}
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,31000,443,20); fix_l4(f);
	at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen);
	CHECK(at_nat_mapping_count(&st)==256);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,17,32000,123,20); fix_l4(f);
	at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen);
	/* TCP mapping still present: reply delivered */
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,PHONE_IP,6,443,31000,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,4000)==AT_NAT_RX_DELIVER);
	/* bulk regression loop: many roundtrips (count + soak) */
	cfg_full(&st);
	for (i=0;i<120;i++)
		roundtrip(&st,0x01010101u,17,(uint16_t)(33000+i),123,20,
			  0x01010101u,10000+i*10);
}


/* v7.2 regression hunt R0-R10 + cheap P2 */
static void s17_v72(void)
{
	AtNatState st; uint8_t f[1600], rep[512], r[1600];
	uint32_t rlen, n;
	/* R0 Ethernet-in first DISCOVER/ARP suppressed, repeat opens */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7201,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_bridge_suppressed==1 && st.tx_dhcp_bridge==0);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7201,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(st.dhcp_gate_open && st.tx_gate_repeat_bridge==1);
	cfg_full(&st);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_arp_proxy_suppressed==1);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	/* R1 wire port never 0 after wire_remote/DNS change */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53000,53,29); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(be16at(f,34)==53000);
	st.cfg.phone_dns=0x08080808u; /* renew DNS change, no flush */
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53000,53,29); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(be16at(f,34)==53000 && be32at(f,30)==0x08080808u);
	/* R3 REQUEST src0 opt50=title_ip no opt54 -> identity ACK */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7203,3,TITLE_IP,0);
	{ uint32_t k; for(k=0;k+2<n;k++) if(f[k]==54&&f[k+1]==4) f[k]=0; }
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(st.tx_dhcp_identity>=1 && st.tx_dhcp_starved==0);
	/* R3 INFORM phone-subnet src -> phone gw/dns */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7204,1,0,0);
	{ uint32_t k; for(k=0;k+2<n;k++) if(f[k]==53&&f[k+1]==1) f[k+2]=8; }
	f[26]=10;f[27]=177;f[28]=121;f[29]=103;
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(be32at(rep,26)==PHONE_GW); /* INFORM ACK src/siaddr phone gw, yiaddr 0 */
	CHECK(be32at(rep,14+20+8+20)==PHONE_GW);
	/* R4 helpers: combined evidence, strong revert release */
	CHECK(at_ns_flowb_wired(true,true,false,false,false,false));
	CHECK(!at_ns_flowb_wired(true,true,false,false,false,true));
	CHECK(at_ns_flowb_wired(true,true,false,true,false,true));
	CHECK(!at_ns_flowb_wired(true,false,true,true,true,false));
	CHECK(!at_ns_revert_clock_release(false,false,false));
	CHECK(at_ns_revert_clock_release(false,true,false));
	CHECK(at_ns_linkstate_flowb(0,0x10000,false,true,true)==0x1000Bu);
	CHECK(at_ns_linkstate_flowb(2,0x10000,false,true,true)==0x1000Bu);
	/* R6 TCP/53 LAN resolver NAT Ethernet-out, local Ethernet-in */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,6,53100,53,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,6,53100,53,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(be32at(f,30)==PHONE_GW && st.tx_tcp53_nat==1);
	/* R7 DNS/gw-MAC poison rejected */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = mk(f,GW_MAC,TITLE_MAC,0x0AB17967u,PHONE_GW,17,53001,53,29); fix_l4(f);
	at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	CHECK(st.cfg.title_dns==ROUTER_IP);
	cfg_full(&st);
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,0xC0A80264u,6,14000,443,20); fix_l4(f);
	at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen);
	CHECK(!st.cfg.title_gw_mac_known);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,17,53002,53,29); fix_l4(f);
	at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen);
	CHECK(st.cfg.title_gw_mac_known &&
	      memcmp(st.cfg.title_gw_mac,ROUTER_MAC,6)==0);
	/* R8 legit DNS /16 gw */
	CHECK(at_nat_identity_valid(TITLE_IP,ROUTER_IP,0x01000001u,PHONE_IP,0xFFFFFF00u));
	CHECK(at_nat_identity_valid(TITLE_IP,ROUTER_IP,0x5E8C0E0Eu,PHONE_IP,0xFFFFFF00u));
	CHECK(at_nat_identity_valid(0x0A0005D5u,0x0A000001u,0x01000001u,PHONE_IP,0xFFFFFF00u));
	CHECK(!at_nat_identity_valid(TITLE_IP,ROUTER_IP,0xA9FE0101u,PHONE_IP,0xFFFFFF00u));
	/* R9 DHCP ACK is not data credit; NAT reply is */
	cfg_full(&st); st.dhcp_xid_outstanding=0x7209; st.dhcp_xid_ms=1000;
	n = mk_dhcp_reply(f,0x7209,5,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,2000)==AT_NAT_RX_DELIVER);
	CHECK(st.rx_data_delivered==0);
	roundtrip(&st,0x01010101u,17,53200,123,20,0x01010101u,3000);
	CHECK(st.rx_data_delivered>=1);
	/* R10 L2 DA + ARP bridge DA rewrite */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = mk(f,OWN_MAC,TITLE_MAC,0x0AB17967u,PHONE_GW,17,53003,53,29); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(memcmp(f,GW_MAC,6)==0 && st.tx_l2_da_rewritten>=1);
	n = mk_arp(f,1,TITLE_MAC,0x0AB17967u,ROUTER_MAC,PHONE_GW);
	memcpy(f,ROUTER_MAC,6); /* stale DA */
	CHECK(at_nat_outbound(&st,f,n,true,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(memcmp(f,BCAST,6)==0 && st.tx_arp_da_rewritten>=1);
	/* P2 DECLINE hygiene + xid track */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7210,1,0,0);
	{ uint32_t k; for(k=0;k+2<n;k++) if(f[k]==53&&f[k+1]==1) f[k+2]=4; }
	f[14+20+8+3]=5; /* hops */
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(f[14+20+8+3]==0 && (f[14+20+8+10]&0x80)!=0);
	CHECK(st.dhcp_xid_outstanding==0x7210 && st.tx_decline_release_fwd==1);
	/* P2 inbound auth variant src0+opt54, xid expiry */
	cfg_full(&st); st.dhcp_xid_outstanding=0x7211; st.dhcp_xid_ms=1000;
	n = mk_dhcp_reply(f,0x7211,2,0x0AB17967u,PHONE_GW);
	f[26]=f[27]=f[28]=f[29]=0; /* src 0, siaddr=phone gw */
	f[62]=10;f[63]=177;f[64]=121;f[65]=180;
	CHECK(at_nat_inbound(&st,f,n,2000)==AT_NAT_RX_DELIVER);
	cfg_full(&st); st.dhcp_xid_outstanding=0x9999; st.dhcp_xid_ms=1000;
	n = mk_dhcp_reply(f,0x7212,5,0x0AB17967u,PHONE_GW);
	CHECK(at_nat_inbound(&st,f,n,40000)==AT_NAT_RX_DELIVER);
	CHECK(st.rx_dhcp_xid_expired==1);
	/* P2 mask change drops title_phone outside subnet */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	at_nat_set_phone(&st,PHONE_IP,PHONE_GW,PHONE_GW,0xFFFFFF80u,OWN_MAC,GW_MAC,true);
	CHECK(st.cfg.title_phone_ip==0);
	/* P2 ARP answer rate limit */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u;
	{ uint32_t i, delivered=0;
	  for(i=0;i<8;i++){ n=mk_arp(r,1,GW_MAC,PHONE_GW,OWN_MAC,0x0AB17967u);
	    memcpy(r,OWN_MAC,6);
	    if(at_nat_inbound(&st,r,n,5000)==AT_NAT_RX_DELIVER) delivered++; }
	  CHECK(delivered==4 && st.rx_arp_answer_rate_limited==4); }
	/* P2 first-fragment MSS clamp NAT */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x01010101u,6,53300,443,20);
	f[20]=0x20; f[21]=0; /* MF first frag */
	f[46]=0x60; f[47]=0x02; f[54]=2; f[55]=4; f[56]=0x05; f[57]=0xB4;
	fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(be16at(f,56)==1360 && l4_csum_ok(f));
}

/* v7.3 final-check F1-F7 regressions */
static void s18_v73(void)
{
	AtNatState st; uint8_t f[1600], rep[1600], r[1600];
	uint32_t rlen, n, i;
	/* F2 burst count>=4 at 10 ms must NOT open (span rule) */
	cfg_full(&st);
	for (i = 0; i < 4; i++) {
		n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7301,1,0,0);
		CHECK(at_nat_outbound(&st,f,n,false,1000+i*10,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	}
	CHECK(!st.dhcp_gate_open && st.tx_gate_repeat_bridge==0);
	CHECK(st.tx_bridge_suppressed==4 && st.tx_dhcp_starved==0);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7301,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,1700,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(st.dhcp_gate_open && st.tx_gate_repeat_bridge==1);
	cfg_full(&st);
	for (i = 0; i < 4; i++) {
		n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
		CHECK(at_nat_outbound(&st,f,n,false,1000+i*10,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	}
	CHECK(!st.arp_gate_open && st.tx_gate_repeat_arp==0);
	/* F2 DHCP backoff >30 s repeats eventually bridge */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7302,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7302,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,32000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7302,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7302,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,63000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	/* F1 gate expiry: +91 s replug DISCOVER suppressed again */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7303,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7303,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7303,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,93000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(!st.dhcp_gate_open && st.tx_gate_close_expired>=1);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,false,93100,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	/* F1 eth-up close + counter */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7304,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7304,1,0,0);
	at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen);
	CHECK(st.dhcp_gate_open);
	at_nat_gate_close_eth_up(&st,3000);
	CHECK(!at_nat_gate_fresh(&st,3000) && st.tx_gate_close_eth_up==1);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7304,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,4000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	/* F1 single wired-down ARP never latches arp gate */
	cfg_full(&st);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(!st.arp_gate_open && st.tx_gate_repeat_arp==0);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,false,999000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_arp_proxy_suppressed==1);
	/* F1/F6 dhcp gate bypass does not latch/count arp repeat */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7305,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7305,1,0,0);
	at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen);
	n = mk_arp(f,1,TITLE_MAC,TITLE_IP,BCAST,ROUTER_IP);
	CHECK(at_nat_outbound(&st,f,n,false,2500,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(!st.arp_gate_open && st.tx_gate_repeat_arp==0);
	/* F1 LAN success closes gate + title-phone bypass */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u; st.title_phone_ms=1000;
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,PC_IP,6,21,50000,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.bypass_blocked && !at_nat_title_phone_fresh(&st,2000));
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7306,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,3000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	/* F4 lan recency timestamp, not cumulative ever */
	CHECK(at_nat_lan_recent(&st,30000,60000));
	CHECK(!at_nat_lan_recent(&st,63000,60000));
	CHECK(at_ns_flowb_wired(true,true,false,false,false,
		at_nat_lan_recent(&st,63000,60000)));
	CHECK(!at_ns_flowb_wired(true,true,false,false,false,
		at_nat_lan_recent(&st,30000,60000)));
	/* F1 session close counter */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7307,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7307,1,0,0);
	at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen);
	at_nat_session_end(&st);
	CHECK(!st.dhcp_gate_open && st.tx_gate_close_session==1);
	/* F1 tentative/title-phone bypass expiry */
	cfg_full(&st); st.dhcp_tentative_ip=0x0AB17967u; st.dhcp_tentative_ms=1000;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7308,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(!st.dhcp_gate_open); /* bypass does not latch */
	st.dhcp_discover_count=0; /* isolate bypass expiry from repeat */
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7308,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,40000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u; st.title_phone_ms=1000;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7309,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	st.dhcp_discover_count=0;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7309,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,200000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	/* F2/F6 single-send: suppressed distinct, starved at fallback */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7310,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_bridge_suppressed==1 && st.tx_dhcp_starved==0);
	CHECK(at_nat_poll(&st,5000,false,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(at_nat_poll(&st,9000,false,rep,sizeof rep,&rlen)==AT_NAT_TX_REPLY_TO_TITLE);
	CHECK(st.tx_dhcp_starved==1 && st.tx_dhcp_fallback_identity==1);
	CHECK(be32at(rep,58)==TITLE_IP); /* identity yiaddr */
	/* LAN answer cancels fallback, no starved */
	cfg_full(&st);
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7311,1,0,0);
	at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen);
	n = mk(f,PC_MAC,TITLE_MAC,TITLE_IP,PC_IP,6,21,50000,20); fix_l4(f);
	at_nat_outbound(&st,f,n,false,2000,rep,sizeof rep,&rlen);
	CHECK(at_nat_poll(&st,20000,false,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(st.tx_dhcp_starved==0 && st.tx_dhcp_fallback_identity==0);
	/* single-send no identity: bridge fallback */
	cfg_full(&st); st.cfg.title_ip=0; st.cfg.title_gw=0; st.cfg.title_dns=0;
	n = eth_build_dhcp(f,sizeof f,TITLE_MAC,0x7312,1,0,0);
	CHECK(at_nat_outbound(&st,f,n,false,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_LOCAL_ONLY);
	CHECK(at_nat_poll(&st,9000,false,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(st.tx_dhcp_starved==1 && st.tx_dhcp_fallback_bridge==1);
	CHECK(st.dhcp_gate_open && memcmp(rep+6,OWN_MAC,6)==0);
	/* F6 tcp53/DA counters roll back on TX failure */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,ROUTER_IP,6,53100,53,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(st.tx_tcp53_nat==1);
	at_nat_tx_failed(&st);
	CHECK(st.tx_tcp53_nat==0);
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u; st.title_phone_ms=1000;
	n = mk(f,OWN_MAC,TITLE_MAC,0x0AB17967u,PHONE_GW,17,53003,53,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	CHECK(st.tx_l2_da_rewritten==1);
	at_nat_tx_failed(&st);
	CHECK(st.tx_l2_da_rewritten==0);
	/* F7 unsolicited L2 delivered, no credit; solicited credits */
	cfg_full(&st); st.cfg.title_phone_ip=0x0AB17967u; st.title_phone_ms=1000;
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,0x0AB17967u,17,123,53000,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DELIVER);
	CHECK(st.rx_data_delivered==0);
	n = mk(f,GW_MAC,TITLE_MAC,0x0AB17967u,0x01010101u,17,53000,123,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,3000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	n = mk(r,OWN_MAC,GW_MAC,0x01010101u,0x0AB17967u,17,123,53000,20); fix_l4(r);
	CHECK(at_nat_inbound(&st,r,n,4000)==AT_NAT_RX_DELIVER);
	CHECK(st.rx_data_delivered==1);
	/* F7 ICMP-error via mapping credits rx_data */
	cfg_full(&st);
	n = mk(f,ROUTER_MAC,TITLE_MAC,TITLE_IP,0x08080808u,17,40001,53,20); fix_l4(f);
	CHECK(at_nat_outbound(&st,f,n,true,1000,rep,sizeof rep,&rlen)==AT_NAT_TX_FORWARD);
	{
		uint8_t emb[512];
		mk(emb,OWN_MAC,GW_MAC,PHONE_IP,0x08080808u,17,40001,53,8);
		n = mk(r,OWN_MAC,GW_MAC,PHONE_GW,PHONE_IP,1,0,0,36);
		r[34]=3; r[35]=3;
		memcpy(r+42,emb+14,28);
		CHECK(at_nat_inbound(&st,r,n,2000)==AT_NAT_RX_DELIVER);
		CHECK(st.rx_icmp_error_delivered==1 && st.rx_data_delivered==1);
	}
}

int main(void)
{
	s1_ethernet_in_lan();
	s2_ethernet_in_race();
	s3_hot_pull();
	s4_dhcp_lifecycle();
	s5_boot_only_phone();
	s6_unlearned_gw_dns();
	s7_replug_lease_change();
	s8_checksum_offload();
	s9_fragments_icmp_err();
	s10_port_collision();
	s11_expiry_full();
	s12_bcast_mcast();
	s13_inbound_guards();
	s14_fuzz();
	s15_v7_features();
	s16_wave2();
	s17_v72();
	s18_v73();
	printf("sim_v7: %d checks, %d failures; %d desired-v7 checks, "
	       "%d XFAIL (known gaps), %d XPASS\n",
	       checks, failures, xchecks, xfails, xpasses);
	return failures ? 1 : 0;
}
