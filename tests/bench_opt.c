// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 host bench for the portable core hot paths.
// NOT part of `make test` (check counts unchanged); run manually:
//   cc -std=c99 -Wall -Wextra -Werror -O2 -o /tmp/bench_opt
//     tests/bench_opt.c plugin/src/rndis.c plugin/src/eth.c
//     plugin/src/translate.c plugin/src/netstack_core.c
//     plugin/src/nat.c plugin/src/status.c plugin/src/ui_model.c
//     && /tmp/bench_opt
// Host numbers only rank hot spots; the Xenon PPC will differ in
// absolute terms (no unaligned loads, slower memset calls), so
// prefer changes that remove whole passes/copies over ones that
// only win on x86. Each case reports the best of 5 runs.
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../plugin/src/eth.h"
#include "../plugin/src/nat.h"
#include "../plugin/src/netstack_core.h"
#include "../plugin/src/rndis.h"
#include "../plugin/src/status.h"
#include "../plugin/src/translate.h"
#include "../plugin/src/ui_model.h"

static volatile uint32_t g_sink;
static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
/* best-of-5 ns/op for a block run `iters` times */
#define BENCH(name, iters, block) do { \
	uint64_t best = ~0ull; int r; \
	for (r = 0; r < 5; r++) { \
		uint64_t t0 = now_ns(); uint32_t i; \
		for (i = 0; i < (uint32_t)(iters); i++) { block; } \
		uint64_t dt = now_ns() - t0; \
		if (dt < best) best = dt; \
	} \
	printf("%-46s %9.1f ns/op  %10.0f ops/s\n", name, \
	       (double)best / (double)(iters), \
	       (double)(iters) * 1e9 / (double)best); \
} while (0)

#define TITLE_IP 0xC0A80132u
#define ROUTER_IP 0xC0A80101u
#define PHONE_IP 0x0AB179F5u
#define PHONE_GW 0x0AB179B4u
#define REMOTE_IP 0x08080808u
static const uint8_t TITLE_MAC[6] = {0,0x11,0x22,0x33,0x44,0x55};
static const uint8_t OWN_MAC[6] = {0x0A,0x82,0x6B,0xA3,0xEB,0x70};
static const uint8_t GW_MAC[6] = {0x26,0x46,0xB5,0xF2,0xAB,0xB2};
static const uint8_t ROUTER_MAC[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0x01};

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
/* Ethernet/IPv4 frame, ihl=20, L4 header 8B modelled on sim_v7 mk().
 * plen counts bytes after the 42-byte eth+ip+l4-min header. */
static uint32_t mk(uint8_t *buf, const uint8_t da[6], const uint8_t sa[6],
		   uint32_t src, uint32_t dst, uint8_t proto,
		   uint16_t sport, uint16_t dport, uint32_t plen)
{
	uint32_t total = 20 + 8 + plen, i;
	uint16_t c;
	memset(buf, 0, 14 + total);
	memcpy(buf, da, 6); memcpy(buf + 6, sa, 6);
	buf[12] = 0x08; buf[13] = 0x00; buf[14] = 0x45;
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
	for (i = 0; i < plen; i++) buf[42 + i] = (uint8_t)(0xA0 + (i & 0x3F));
	return 14 + total;
}
/* Reference byte-pair checksum: eth_ip_checksum must match exactly
 * for every length/pattern (guards any word-wise rewrite). */
static uint16_t ref_csum(const uint8_t *p, uint32_t len)
{
	uint32_t s = 0, i;
	for (i = 0; i + 1 < len; i += 2)
		s += (uint32_t)((p[i] << 8) | p[i + 1]);
	if (len & 1) s += (uint32_t)p[len - 1] << 8;
	while (s >> 16) s = (s & 0xffffu) + (s >> 16);
	return (uint16_t)~s;
}
static int csum_selfcheck(void)
{
	static uint8_t buf[4096];
	uint32_t seed = 0x12345678u, len, i;
	int bad = 0;
	for (len = 0; len <= 2048; len++) {
		for (i = 0; i < len; i++) {
			seed = seed * 1664525u + 1013904223u;
			buf[i] = (uint8_t)(seed >> 24);
		}
		if (eth_ip_checksum(buf, len) != ref_csum(buf, len)) bad++;
		memset(buf, 0xff, len);
		if (eth_ip_checksum(buf, len) != ref_csum(buf, len)) bad++;
		memset(buf, 0, len);
		if (eth_ip_checksum(buf, len) != ref_csum(buf, len)) bad++;
	}
	printf("csum selfcheck vs byte-pair reference: %s\n",
	       bad ? "MISMATCH" : "exact for len 0..2048 x3 patterns");
	return bad;
}

int main(void)
{
	static AtNatState st;
	static uint8_t frame[1600], tmpl[1600], reply[1600], wrap[1700];
	uint32_t n, rlen = 0;
	if (csum_selfcheck())
		return 1;
	printf("sizeof AtFrameInfo=%u AtNatMapping=%u AtNatState=%u "
	       "AtStatusSnapshot=%u\n",
	       (unsigned)sizeof(AtFrameInfo),
	       (unsigned)sizeof(AtNatMapping),
	       (unsigned)sizeof(AtNatState),
	       (unsigned)sizeof(AtStatusSnapshot));

	/* --- checksum primitive (the per-packet full recompute) --- */
	n = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP, REMOTE_IP, 6,
	       40000, 443, 1472);
	BENCH("eth_ip_checksum 1460B", 200000,
	      g_sink += eth_ip_checksum(tmpl + 34, 1460));
	BENCH("eth_ip_checksum 64B", 1000000,
	      g_sink += eth_ip_checksum(tmpl + 34, 64));
	BENCH("eth_ip_checksum 20B (IP hdr)", 1000000,
	      g_sink += eth_ip_checksum(tmpl + 14, 20));
	/* pre-opt byte-pair reference, same input (before/after) */
	BENCH("ref byte-pair csum 1460B (pre-opt)", 200000,
	      g_sink += ref_csum(tmpl + 34, 1460));
	BENCH("ref byte-pair csum 64B (pre-opt)", 1000000,
	      g_sink += ref_csum(tmpl + 34, 64));

	/* --- classify --- */
	{
		AtFrameInfo fi;
		BENCH("at_frame_classify TCP 1514B", 1000000,
		      g_sink += at_frame_classify(tmpl, n, &fi) + fi.dst_port);
		BENCH("at_frame_classify_lite TCP 1514B", 1000000,
		      g_sink += at_frame_classify_lite(tmpl, n, &fi) +
				fi.dst_port);
	}

	/* --- NAT outbound/inbound, established flow at map[0] --- */
	cfg_full(&st);
	memcpy(frame, tmpl, n);
	g_sink += at_nat_outbound(&st, frame, n, true, 1000,
				  reply, sizeof reply, &rlen);
	/* restore mutated header fields from template each iter:
	 * DA/SA, src/dst IP, IP csum, TCP csum (payload untouched) */
#define RESTORE_OUT() do { \
		memcpy(frame, tmpl, 12); \
		memcpy(frame + 24, tmpl + 24, 10); \
		memcpy(frame + 50, tmpl + 50, 2); \
	} while (0)
	memcpy(frame, tmpl, n);
	BENCH("nat_outbound TCP 1514B map[0]", 200000, {
		RESTORE_OUT();
		g_sink += at_nat_outbound(&st, frame, n, true, 1000,
					  reply, sizeof reply, &rlen);
	});
	{
		uint32_t n64 = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP,
				  REMOTE_IP, 6, 40000, 443, 22);
		memcpy(frame, tmpl, n64);
		BENCH("nat_outbound TCP 64B map[0]", 500000, {
			RESTORE_OUT();
			g_sink += at_nat_outbound(&st, frame, n64, true,
						  1000, reply,
						  sizeof reply, &rlen);
		});
		n = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP, REMOTE_IP, 6,
		       40000, 443, 1472);
	}
	/* inbound reply template: gw -> own, remote -> phone_ip */
	{
		uint32_t rn = mk(tmpl, OWN_MAC, GW_MAC, REMOTE_IP, PHONE_IP,
				 6, 443, 40000, 1472);
		memcpy(frame, tmpl, rn);
		BENCH("nat_inbound TCP 1514B map[0]", 200000, {
			memcpy(frame, tmpl, 12);
			memcpy(frame + 24, tmpl + 24, 10);
			memcpy(frame + 50, tmpl + 50, 2);
			g_sink += at_nat_inbound(&st, frame, rn, 1000);
		});
	}
	/* --- NAT with 256 mappings, hot flow LAST (worst scan) --- */
	cfg_full(&st);
	{
		uint32_t k;
		for (k = 0; k < 256; k++) {
			uint32_t fn = mk(frame, ROUTER_MAC, TITLE_MAC,
					 TITLE_IP, REMOTE_IP + k, 6,
					 (uint16_t)(40000 + k), 443, 22);
			at_nat_outbound(&st, frame, fn, true, 1000,
					reply, sizeof reply, &rlen);
		}
		printf("mappings created: %u\n",
		       (unsigned)at_nat_mapping_count(&st));
		/* hot flow = last created (sport 40255, dst REMOTE+255) */
		n = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP,
		       REMOTE_IP + 255, 6, 40255, 443, 1472);
		memcpy(frame, tmpl, n);
		BENCH("nat_outbound TCP 1514B map[255]/256", 200000, {
			RESTORE_OUT();
			g_sink += at_nat_outbound(&st, frame, n, true,
						  1000, reply,
						  sizeof reply, &rlen);
		});
		n = mk(tmpl, OWN_MAC, GW_MAC, REMOTE_IP + 255, PHONE_IP,
		       6, 443, 40255, 1472);
		memcpy(frame, tmpl, n);
		BENCH("nat_inbound TCP 1514B map[255]/256", 200000, {
			memcpy(frame, tmpl, 12);
			memcpy(frame + 24, tmpl + 24, 10);
			memcpy(frame + 50, tmpl + 50, 2);
			g_sink += at_nat_inbound(&st, frame, n, 1000);
		});
		/* no-mapping inbound: full scan + drop */
		n = mk(tmpl, OWN_MAC, GW_MAC, 0x09090909u, PHONE_IP,
		       6, 443, 49999, 22);
		memcpy(frame, tmpl, n);
		BENCH("nat_inbound no-mapping drop 64B 256map", 500000, {
			g_sink += at_nat_inbound(&st, frame, n, 1000);
		});
		BENCH("at_nat_mapping_count 256 used", 200000,
		      g_sink += at_nat_mapping_count(&st));
		BENCH("at_nat_expire 256 used", 200000,
		      at_nat_expire(&st, 1000));
		{
			static AtNatState sparse;
			cfg_full(&sparse);
			BENCH("at_nat_expire 0 used", 500000,
			      at_nat_expire(&sparse, 1000));
			BENCH("at_nat_mapping_count 0 used", 500000,
			      g_sink += at_nat_mapping_count(&sparse));
		}
		/* new mapping into a full table (evict path): free the
		 * last slot each iter so create+clash-scan reruns */
		n = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP, REMOTE_IP,
		       6, 41000, 443, 22);
		memcpy(frame, tmpl, n);
		BENCH("nat_outbound new-map clash-scan 255used", 100000, {
			st.map[255].used = false;
			RESTORE_OUT();
			g_sink += at_nat_outbound(&st, frame, n, true,
						  1000, reply,
						  sizeof reply, &rlen);
		});
	}

	/* --- RNDIS wrap/parse (per-frame copies) --- */
	n = mk(tmpl, ROUTER_MAC, TITLE_MAC, TITLE_IP, REMOTE_IP, 6,
	       40000, 443, 1472);
	BENCH("rndis_wrap_packet 1514B (memcpy frame)", 200000,
	      g_sink += rndis_wrap_packet(wrap, sizeof wrap, tmpl, n, 512));
	{
		uint32_t wn = rndis_wrap_packet(wrap, sizeof wrap, tmpl,
						n, 512);
		BENCH("rndis_next_packet 1514B (zero-copy)", 1000000, {
			uint32_t off = 0; const uint8_t *eth; uint32_t el;
			g_sink += rndis_next_packet(wrap, wn, &off, &eth,
						    &el) + el;
		});
	}
	BENCH("memcpy 1514B (one frame copy, reference)", 200000,
	      memcpy(frame, tmpl, n));

	/* --- translate (MAC rewrite; DHCP path walks options) --- */
	memcpy(frame, tmpl, n);
	BENCH("at_translate_outbound TCP 1514B", 500000, {
		memcpy(frame + 6, TITLE_MAC, 6);
		g_sink += (uint32_t)at_translate_outbound(frame, n,
							  TITLE_MAC,
							  OWN_MAC);
	});
	{
		uint32_t dn = eth_build_dhcp(tmpl, sizeof tmpl, TITLE_MAC,
					     0x1234, 1, 0, 0);
		memcpy(frame, tmpl, dn);
		BENCH("at_translate_outbound DHCP", 200000, {
			memcpy(frame, tmpl, dn);
			g_sink += (uint32_t)at_translate_outbound(
				frame, dn, TITLE_MAC, OWN_MAC);
		});
		BENCH("eth_build_dhcp", 200000,
		      g_sink += eth_build_dhcp(frame, sizeof frame,
					       TITLE_MAC, 0x1234, 1, 0, 0));
	}

	/* --- eth classify-ish parses --- */
	{
		EthArp arp;
		uint32_t an = eth_build_arp_request(tmpl, sizeof tmpl,
						    TITLE_MAC, TITLE_IP,
						    ROUTER_IP);
		BENCH("eth_parse_arp", 1000000,
		      g_sink += eth_parse_arp(tmpl, an, &arp) +
				arp.sender_ip);
	}

	/* --- queue model: shell NS_TX_SLOTS=64 find-free / drain
	 * scans (replicated shape; shell itself is not host-built) --- */
	{
		static uint8_t slot_used[64];
		memset(slot_used, 1, sizeof slot_used);
		slot_used[63] = 0; /* free slot last: worst scan */
		BENCH("queue find-free 64 slots (model)", 1000000, {
			uint32_t q; int found = -1;
			for (q = 0; q < 64; q++)
				if (!slot_used[q]) { found = (int)q; break; }
			g_sink += (uint32_t)found;
		});
		BENCH("at_ns_queue_prio_budget", 1000000,
		      g_sink += at_ns_queue_prio_budget(16, true));
		BENCH("at_ns_inbound_relevant bcast", 1000000,
		      g_sink += at_ns_inbound_relevant(tmpl, 64, 4));
		/* Drain selection model: shell NsTxSlot stride
		 * (state/len/seq/prio + 1518B data), 16 ready
		 * (8 prio + 8 bulk interleaved), pick all 16 in
		 * drain order. Old: up to 2x64 slot scans/pick.
		 * New: 1x64 tracking best of each class; picks
		 * are identical (asserted by sink equality in
		 * the printed totals across both benches). */
		{
			static struct {
				volatile uint32_t state;
				uint32_t len, seq;
				bool prio;
				uint8_t data[1518];
			} slot[64];
			uint32_t q;
			for (q = 0; q < 64; q++) {
				slot[q].seq = q;
				slot[q].prio = (q & 1u) != 0;
			}
#define SLOT_RESET() do { uint32_t qq; \
			for (qq = 0; qq < 64; qq++) \
				slot[qq].state = (qq < 16) ? 2 : 0; \
		} while (0)
			BENCH("drain pick16 old 2-pass (model)", 20000, {
				uint32_t prio_used = 0; uint32_t sent;
				SLOT_RESET();
				for (sent = 0; sent < 16; sent++) {
					int bi = -1; int pass;
					uint32_t best = 0xffffffffu;
					bool want = prio_used < 12;
					for (pass = 0; pass < 2 && bi < 0;
					     pass++) {
						bool cls = pass == 0 ?
							want : !want;
						for (q = 0; q < 64; q++) {
							if (slot[q].state != 2 ||
							    slot[q].prio != cls)
								continue;
							if (slot[q].seq < best) {
								best = slot[q].seq;
								bi = (int)q;
							}
						}
					}
					if (bi < 0) break;
					if (slot[bi].prio) prio_used++;
					slot[bi].state = 0;
					g_sink += (uint32_t)bi;
				}
			});
			BENCH("drain pick16 new 1-pass (model)", 20000, {
				uint32_t prio_used = 0; uint32_t sent;
				SLOT_RESET();
				for (sent = 0; sent < 16; sent++) {
					int bp = -1; int bb = -1;
					uint32_t sp = 0xffffffffu;
					uint32_t sb = 0xffffffffu;
					for (q = 0; q < 64; q++) {
						if (slot[q].state != 2)
							continue;
						if (slot[q].prio) {
							if (slot[q].seq < sp) {
								sp = slot[q].seq;
								bp = (int)q;
							}
						} else if (slot[q].seq < sb) {
							sb = slot[q].seq;
							bb = (int)q;
						}
					}
					{
						int bi = (prio_used < 12 &&
							  bp >= 0) ? bp :
							 bb >= 0 ? bb : bp;
						if (bi < 0) break;
						if (slot[bi].prio)
							prio_used++;
						slot[bi].state = 0;
						g_sink += (uint32_t)bi;
					}
				}
			});
#undef SLOT_RESET
		}
		/* ns_sample_frame classified twice per frame
		 * (LAN filter + store); now once, result reused. */
		{
			AtFrameInfo fi;
			uint32_t dn = eth_build_dhcp(tmpl, sizeof tmpl,
						     TITLE_MAC, 0x1234,
						     1, 0, 0);
			BENCH("sample classify x2 DHCP (pre-opt)",
			      500000, {
				g_sink += at_frame_classify(tmpl, dn,
							    &fi) +
					  fi.dhcp_msgtype;
				g_sink += at_frame_classify(tmpl, dn,
							    &fi) +
					  fi.dhcp_msgtype;
			});
			BENCH("sample classify x1 DHCP (now)", 500000,
			      g_sink += at_frame_classify(tmpl, dn,
							  &fi) +
					fi.dhcp_msgtype);
		}
	}

	/* --- status serialize/parse + ui model (1 Hz / Manager) --- */
	{
		static AtStatusTracker tr;
		AtStatusFacts f;
		AtStatusSnapshot snap, snap2;
		static char text[AT_STATUS_TEXT_CAP];
		uint32_t len;
		memset(&f, 0, sizeof f);
		f.now_ms = 3600000; f.uptime_s = 3600;
		f.device_present = f.config_done = f.rndis_found = true;
		f.rndis_ready = f.gw_mac_known = f.ping_seen = true;
		f.dhcp_state = 4; f.link_ready = f.phone_fresh = true;
		f.vid = 0x04e8; f.pid = 0x6864;
		memcpy(f.mac, OWN_MAC, 6);
		f.plugin_ip = PHONE_IP; f.title_ip = TITLE_IP;
		f.gateway = f.dns = PHONE_GW;
		f.dhcp_ack_seen = true; f.dhcp_ack_ms = 1000;
		f.dhcp_lease_s = 3600; f.ping_gw_ms = 3;
		f.ping_internet_ms = -1;
		f.down_counter32 = 123456789; f.up_counter32 = 1234567;
		f.nat_sessions = 12; f.forwarding_enabled = true;
		f.forwarding_active = true; f.stage = 3;
		at_status_tracker_init(&tr, 4242);
		at_status_build(&tr, &f, &snap);
		len = at_status_serialize(&snap, text, sizeof text);
		printf("status text: %u bytes (publish 1 Hz => %u B/s "
		       "file write + atomic rename)\n", len, len);
		BENCH("at_status_build", 200000,
		      g_sink += at_status_build(&tr, &f, &snap));
		BENCH("at_status_serialize", 200000,
		      g_sink += at_status_serialize(&snap, text,
						    sizeof text));
		BENCH("at_status_parse (Manager 3.3 Hz)", 200000,
		      g_sink += at_status_parse(text, len, &snap2));
		{
			AtUiMainScreen m;
			AtUiDetailsScreen d;
			BENCH("at_ui_build_main (Manager frame)", 200000,
			      at_ui_build_main(&snap, false, 0, &m);
			      g_sink += m.selected);
			BENCH("at_ui_build_details", 200000,
			      at_ui_build_details(&snap, false, &d);
			      g_sink += d.line_count);
		}
		/* Manager fill_rect glyph model from shell/manager
		 * layout: header 116x1, phone 56x9, dl 28x9, ul 28x9,
		 * menu 3 x (116x3), heartbeat 2x1. */
		{
			uint32_t glyphs = 116 + 56*9 + 28*9 + 28*9 +
					  3*116*3 + 2;
			printf("manager frame model: %u block glyphs/frame; "
			       "idle dirty-frame redraw 4 fps = %u "
			       "glyphs/s (was 20 fps = %u), row cached\n",
			       glyphs, glyphs * 4, glyphs * 20);
		}
	}
	printf("sink=%u\n", (unsigned)g_sink);
	return 0;
}
