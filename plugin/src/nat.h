// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 v7.3 title-IP identity layer (v6 + boot-flow/DNS/MSS/fragment/ICMP-error hardening) (portable C99, host-tested).
//
// Problem proven on console in v5: Stage C forwarding moves frames
// both ways (tx mirrored 93, rx delivered 12, users=1), but Aurora
// still says no internet on Ethernet-pull. The title stack keeps its
// router-subnet identity (e.g. 192.168.1.50, gateway/DNS = router)
// while the phone NAT only routes its own DHCP subnet
// (10.177.121.0/24, plugin lease .245, gateway .180). Mirrored frames
// carried the router-subnet source IP into the phone NAT, so replies
// could never be routed back to a title that also ARPs/DNSes for a
// gateway that does not exist on the phone link.
//
// v6 keeps the title identity exactly as-is (so LAN/FTP and the
// title IP config never change) and translates at the plugin:
//   outbound off-LAN IPv4: src title_ip -> plugin lease IP,
//     SA title_mac -> own_mac, DA -> phone gateway MAC; DNS to the
//     title gateway is redirected to the phone DNS/gateway.
//   inbound: only NAT-mapping matches are delivered, dst lease ->
//     title_ip, DA title_mac, SA = learned title-gateway MAC.
//   ARP who-has title gateway: proxy reply (own_mac) when the
//     caller says the wired link is down/unknown.
//   Title DHCP: never forwarded to the phone (would fight the
//     plugin lease); answered locally with the SAME title identity
//     (title_ip/mask/gateway/DNS) so the config survives cable-out.
//   LAN-destination frames are never sent to the phone (original
//     Ethernet path only) — FTP replies stay off the phone link.
// All decisions/counters here; the shell owns hooks, queues, RNDIS
// and RecvCb delivery. No allocation, no I/O.
#ifndef ANYTETHER_NAT_H
#define ANYTETHER_NAT_H

#include <stdbool.h>
#include <stdint.h>

#define AT_NAT_MAPPINGS 256u
#define AT_NAT_MAP_TIMEOUT_MS 120000u
/* v7.3 F1/F2 gate timing: repeat evidence needs a >=500 ms span
 * (count alone never opens); the repeat window is 5 min so DHCP
 * backoff >30 s still bridges; an opened gate expires 90 s after
 * its last opening/refreshing evidence and closes earlier on
 * Ethernet-up, LAN-identity success, or phone-session change.
 * A single suppressed DISCOVER falls back after 8 s with no LAN
 * answer (identity answer if known, else bridge). */
#define AT_NAT_GATE_TTL_MS 90000u
#define AT_NAT_REPEAT_SPAN_MS 500u
#define AT_NAT_REPEAT_WINDOW_MS 300000u
#define AT_NAT_SINGLE_FALLBACK_MS 8000u
#define AT_NAT_TITLE_PHONE_BYPASS_MS 120000u
#define AT_NAT_TITLE_PHONE_TTL_MS 600000u
#define AT_NAT_L2_CREDIT_WINDOW_MS 120000u

typedef struct {
	uint32_t title_ip;      /* learned, host order, 0 = unknown */
	uint32_t title_mask;    /* learned/assumed, 0 -> /24 assumed */
	uint32_t title_gw;      /* learned router gateway IP */
	uint32_t title_dns;     /* learned DNS server IP */
	uint32_t title_phone_ip;/* title IP if it re-DHCPed to phone subnet */
	bool title_gw_assumed;  /* gw seeded as subnet .1, not observed */
	bool title_dns_assumed; /* dns seeded as subnet .1, not observed */
	uint8_t title_mac[6];
	uint8_t title_gw_mac[6];
	bool title_gw_mac_known;
	uint32_t phone_ip;      /* plugin DHCP lease on phone link */
	uint32_t phone_gw;
	uint32_t phone_dns;     /* 0 -> use phone_gw */
	uint32_t phone_mask;
	uint8_t own_mac[6];     /* RNDIS MAC */
	uint8_t gw_mac[6];      /* phone gateway MAC */
	bool gw_mac_known;
} AtNatConfig;

typedef struct {
	bool used;
	uint8_t proto;          /* 6 TCP, 17 UDP, 1 ICMP */
	uint16_t local_port;    /* title src port / ICMP id */
	uint16_t wire_local_port; /* v7 collision-remapped wire port */
	uint32_t remote_ip;     /* as title sees it (pre-redirect) */
	uint32_t wire_remote_ip;/* as sent on phone link */
	uint16_t remote_port;
	uint32_t last_ms;
	uint32_t packets_out;
	uint32_t packets_in;
	uint16_t ip_id;         /* fragment reassembly key (v7) */
} AtNatMapping;

typedef struct {
	AtNatConfig cfg;
	AtNatMapping map[AT_NAT_MAPPINGS];
	/* Last-flow cache indices into map[] (validated on
	 * every use; 0 after init/flush is just a miss).
	 * Purely a scan shortcut: no semantic state. */
	uint16_t map_cache_out;
	uint16_t map_cache_in;
	/* diagnostics: every path counted, drop reasons named */
	uint32_t tx_seen, tx_arp, tx_dhcp, tx_dns, tx_tcp, tx_udp,
		tx_icmp, tx_other_ip, tx_non_ip, tx_bcast_mcast;
	uint32_t tx_lan_local, tx_nat_forwarded, tx_arp_proxy,
		tx_dhcp_answered, tx_drop_fragment, tx_drop_no_title_ip,
		tx_drop_no_phone, tx_drop_malformed, tx_drop_bcast,
		tx_drop_other_src, tx_map_created, tx_map_full;
	uint32_t rx_seen, rx_nat_delivered, rx_no_mapping,
		rx_not_for_us, rx_arp, rx_dhcp, rx_drop_malformed;
	uint32_t learn_title_ip, learn_title_gw, learn_title_dns;
	/* v7 decisive diagnostics */
	uint32_t tx_dns_redirected, tx_mss_clamped, tx_generic_proto,
		tx_frag_forwarded, tx_dhcp_phone_offer,
		tx_arp_proxy_assumed_gw, learn_assumed_gw_dns;
	uint32_t rx_icmp_error_delivered, rx_arp_gw_learned;
	uint32_t tx_dhcp_forwarded, tx_arp_forwarded,
		rx_dhcp_delivered, rx_arp_delivered;
	uint32_t tx_map_evicted, tx_port_remapped, rx_drop_fragment;
	/* v7.1 wave-2 counters/state */
	uint32_t rx_dhcp_reject, rx_arp_req_answered, rx_arp_reject;
	uint32_t tx_dhcp_bridge, tx_dhcp_identity, tx_dhcp_starved;
	uint32_t tx_overlap_local, learn_reject, dhcp_collapse;
	uint32_t rx_frag_delivered, tx_icmp_csum_fixed;
	uint32_t dhcp_xid_outstanding, dhcp_xid_ms;
	uint32_t dhcp_tentative_ip, last_phone_ip, last_phone_gw;
	bool subnet_overlap;
	/* v7.2 R0 gate + diagnostics */
	uint32_t tx_bridge_suppressed, tx_arp_proxy_suppressed;
	uint32_t tx_gate_repeat_bridge, tx_gate_repeat_arp;
	uint32_t tx_l2_da_rewritten, tx_arp_da_rewritten;
	uint32_t tx_decline_release_fwd, tx_tcp53_nat;
	uint32_t rx_dhcp_xid_expired, rx_arp_answer_rate_limited;
	uint32_t rx_data_delivered; /* real NAT/L2 data, not DHCP/ARP */
	uint32_t dhcp_discover_first_ms, dhcp_discover_count;
	uint32_t arp_gw_first_ms, arp_gw_count;
	uint32_t dhcp_tentative_ms, last_phone_mask, last_phone_dns;
	uint32_t rx_arp_answer_window_ms, rx_arp_answer_window_count;
	bool dhcp_gate_open, arp_gate_open;
	/* v7.3 F1-F7 state/counters */
	uint32_t dhcp_gate_last_ms, arp_gate_last_ms;
	uint32_t dhcp_discover_last_ms, arp_gw_last_ms;
	uint32_t title_phone_ms, title_phone_out_ms;
	uint32_t lan_last_ms; bool lan_seen;
	uint32_t tx_gate_close_expired, tx_gate_close_eth_up;
	uint32_t tx_gate_close_session, tx_gate_close_lan;
	uint32_t tx_title_phone_expired;
	/* v8.2 accounting only: ARP for a LAN peer (title
	 * subnet, not gw/dns) drained LOCAL_ONLY. Eth-in
	 * hardware: 21 such frames had no counter, so a
	 * healthy local drain looked like a TX stall.
	 * Classification/gating unchanged. */
	uint32_t tx_arp_lan_local;
	uint32_t tx_dhcp_fallback_identity, tx_dhcp_fallback_bridge;
	uint32_t dhcp_suppressed_ms, dhcp_suppressed_len;
	uint8_t dhcp_suppressed_frame[512];
	bool pending_tcp53, pending_l2_da, pending_arp_da;
	bool bypass_blocked; /* LAN/eth-up closed title-phone bypass */
	uint32_t rx_dhcp_tentative_promoted;
} AtNatState;
/* v7.1 helpers (host-tested): identity validation + session clear */
bool at_nat_identity_valid(uint32_t title_ip, uint32_t gw, uint32_t dns,
			   uint32_t phone_ip, uint32_t phone_mask);
void at_nat_session_end(AtNatState *st);
/* v7.3: non-mutating freshness (hook-safe reads) + closers.
 * at_nat_gate_fresh/title_phone_fresh honour the TTLs above
 * without writing; expire/poll/outbound do the actual close
 * and bump the gate-close counters. */
bool at_nat_gate_fresh(const AtNatState *st, uint32_t now_ms);
bool at_nat_title_phone_fresh(const AtNatState *st, uint32_t now_ms);
bool at_nat_lan_recent(const AtNatState *st, uint32_t now_ms,
		       uint32_t window_ms);
void at_nat_note_lan_frame(AtNatState *st, uint32_t now_ms);
void at_nat_gate_close_eth_up(AtNatState *st, uint32_t now_ms);
/* Single-send fallback poll (plugin thread): after
 * AT_NAT_SINGLE_FALLBACK_MS with a suppressed DISCOVER and no
 * LAN answer, returns REPLY_TO_TITLE (identity, reply in
 * reply_buf) or FORWARD (bridged DISCOVER in reply_buf), else
 * LOCAL_ONLY. Counts the frame starved at fallback time, so
 * suppressed (at suppression) and starved stay distinct. */
uint32_t at_nat_poll(AtNatState *st, uint32_t now_ms, bool wired_down,
		     uint8_t *reply_buf, uint32_t reply_cap,
		     uint32_t *reply_len);
/* Roll back tcp53/DA-rewrite counters for a FORWARD frame whose
 * phone TX then failed, so they count post-success only. */
void at_nat_tx_failed(AtNatState *st);

void at_nat_init(AtNatState *st, const AtNatConfig *cfg);
/* Refresh phone-side identity (new lease/session) without losing
 * learned title identity or mappings. */
void at_nat_set_phone(AtNatState *st, uint32_t phone_ip,
		      uint32_t phone_gw, uint32_t phone_dns,
		      uint32_t phone_mask, const uint8_t own_mac[6],
		      const uint8_t gw_mac[6], bool gw_mac_known);

/* Frame classification for diagnostics (also used by shell sample
 * ring). All fields 0 when not applicable. */
typedef struct {
	uint16_t ethertype;
	uint8_t ip_proto;
	uint32_t src_ip, dst_ip;
	uint16_t src_port, dst_port;
	bool is_arp, is_dhcp, is_dns, is_bcast, is_mcast;
	uint16_t arp_opcode;
	uint32_t arp_sender_ip, arp_target_ip;
	uint8_t dhcp_msgtype;
	uint32_t dhcp_xid;
	uint32_t dhcp_ciaddr;
	uint8_t dhcp_chaddr[6];
	uint32_t dhcp_opt50, dhcp_opt54;
	uint8_t dhcp_op;
	uint8_t arp_sender_mac[6];
} AtFrameInfo;
bool at_frame_classify(const uint8_t *frame, uint32_t len,
		       AtFrameInfo *out);
/* Header-only classify for hook context: no DHCP option scan. */
bool at_frame_classify_lite(const uint8_t *frame, uint32_t len,
			    AtFrameInfo *out);

enum at_nat_tx_action {
	AT_NAT_TX_LOCAL_ONLY = 0, /* do not send to phone */
	AT_NAT_TX_FORWARD,        /* frame rewritten, send to phone */
	AT_NAT_TX_REPLY_TO_TITLE, /* reply frame built in reply_buf */
	AT_NAT_TX_DROP            /* counted drop, do not send */
};

/* Process one outbound title frame COPY (mutable). May rewrite it
 * in place for phone transmission, or build a reply to deliver to
 * the title via RecvCb (ARP proxy / DHCP answer) into reply_buf.
 * wired_down: caller evidence physical Ethernet is down.
 * v7.3 R0: DHCP bridge + ARP gateway proxy are gated on it OR on
 * repeat evidence (2nd DISCOVER / who-has-gw with a >=500 ms
 * span inside a 5 min window, i.e. no router answered) OR a
 * fresh title phone lease/tentative. First DISCOVER/ARP
 * Ethernet-in stays local so the LAN router wins; Ethernet-out
 * repeats open the gate (Flow B). wired_down alone never
 * latches a gate; gates expire (90 s) and close on Ethernet-up,
 * LAN success, or session change, so a replug cannot race the
 * router or re-poison the gateway ARP cache. Callers pass
 * probe wired-down only, never gate/title_phone-derived state.
 * Returns action; *reply_len set for REPLY_TO_TITLE. */
uint32_t at_nat_outbound(AtNatState *st, uint8_t *frame, uint32_t len,
			 bool wired_down, uint32_t now_ms,
			 uint8_t *reply_buf, uint32_t reply_cap,
			 uint32_t *reply_len);

enum at_nat_rx_action {
	AT_NAT_RX_DROP = 0,   /* not for title; plugin stack may use */
	AT_NAT_RX_DELIVER     /* rewritten, deliver to title user */
};
/* Process one inbound phone frame COPY (mutable). Only NAT mapping
 * matches are delivered (rewritten to title identity). Plugin's
 * own DHCP/ARP/ping traffic returns DROP here and is handled by
 * the plugin stack in parallel. */
uint32_t at_nat_inbound(AtNatState *st, uint8_t *frame, uint32_t len,
			uint32_t now_ms);

/* Expire idle mappings (call from plugin thread poll). */
void at_nat_expire(AtNatState *st, uint32_t now_ms);
uint32_t at_nat_mapping_count(const AtNatState *st);

#endif
