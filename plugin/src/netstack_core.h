// SPDX-License-Identifier: GPL-3.0-or-later
// Tether360 netstack pure logic: stage/strikes/marker/detour-state
// parsing, stage gates, mirror worthiness, auto-revert timing and
// verified-inbound relevance. Ported from AnyWiFi360 v53-v73 pure
// helpers (Omar's own GPL project) so the exact decisions the shell
// makes on console are host-tested here. No I/O, no allocation.
#ifndef ANYTETHER_NETSTACK_CORE_H
#define ANYTETHER_NETSTACK_CORE_H

#include <stdbool.h>
#include <stdint.h>

/* Stage file anytether_netstack_stage.txt: first non-space letter
 * A/B/C (any case) -> 1/2/3; absent/empty/junk -> 0 = off. Default
 * off is the AnyWiFi-proven contract: no flag file, no detours. */
uint32_t at_ns_parse_stage(const char *buf, uint32_t len);

/* Strikes file: leading decimal. Missing/empty -> 0. Present but
 * unparsable -> 2 (fail safe into safe mode). */
uint32_t at_ns_parse_strikes(const char *buf, uint32_t len, bool exists);

/* Risky marker content (state is content, never existence: delete
 * does not stick on console). First token RISKY (any case), or
 * legacy "vNN risky ...", -> 1; CLEAR/empty/other -> 0. */
uint32_t at_ns_marker_state(const char *buf, uint32_t len);

/* Boot-guard decision: leftover RISKY -> strike++ and netstack
 * disabled this boot; 2+ strikes -> persistent safe mode. */
void at_ns_boot_guard_decide(bool marker_present, uint32_t strikes,
			     uint32_t *new_strikes, bool *disable_boot,
			     bool *safe_mode);

/* Delayed detour install timing: 60 s settle, one detour per 30 s
 * observe (2 s when a previous boot of THIS binary proved it). */
#define AT_NS_STAGEA_DELAY_MS 60000u
#define AT_NS_STAGEA_STEP_MS 30000u
#define AT_NS_STAGEA_FAST_MS 2000u
/* v4 safer Stage C. v3 cut the settle to 8 s and the proven
 * observe to 500 ms to catch NicAttach early; on console that
 * still left attach_seen=0/users=0, and the real-test boot froze
 * Aurora at profile-cache loading with NicDetach (a non-essential
 * hook) in-flight. So v4 does the opposite trade: a 30 s minimum
 * settle AND the running title stable for 10 s (90 s hard cap so
 * a missing title signal cannot wait forever), a 5 s observe even
 * for proven hooks, and ONLY the three essential hooks below.
 * Attach is installed first of the three so any re-attach after
 * the settle is captured; capture/walk/re-notify cover the
 * already-attached case. */
#define AT_NS_STAGEC_DELAY_MS 30000u
#define AT_NS_STAGEC_TITLE_STABLE_MS 10000u
#define AT_NS_STAGEC_DELAY_CAP_MS 90000u
#define AT_NS_STAGEC_FAST_MS 5000u
bool at_ns_stage_due(uint32_t stage, uint32_t start_ms, uint32_t now_ms);
bool at_ns_stagec_install_due(uint32_t start_ms, uint32_t now_ms,
			      uint32_t title_stable_ms);

/* Hook indices (must match the shell's NS_H_* enum). Stage A/B
 * still map all ten for diagnosis; Stage C installs only the
 * essential three: Attach (user capture), GetLinkState (link
 * answer), Xmit (forwarding). Detach/Flush/GetStats/GetOpt/
 * SetOpt/UpdateMcast/SetUnicast are pass-through diagnostics in
 * C — every extra kernel patch is freeze risk with no forwarding
 * benefit, and Detach is the proven v3 freeze point. */
#define AT_NS_HOOK_SETUNICAST 0u
#define AT_NS_HOOK_ATTACH 1u
#define AT_NS_HOOK_DETACH 2u
#define AT_NS_HOOK_XMIT 3u
#define AT_NS_HOOK_MCAST 4u
#define AT_NS_HOOK_FLUSH 5u
#define AT_NS_HOOK_GETLINK 6u
#define AT_NS_HOOK_GETSTATS 7u
#define AT_NS_HOOK_GETOPT 8u
#define AT_NS_HOOK_SETOPT 9u
bool at_ns_stagec_hook_wanted(uint32_t hook_index);
/* Stage C install sequence as positions into at_ns_stagea_order:
 * Attach (pos 9) first, GetLinkState (pos 6), Xmit (pos 8) last
 * (hot hook patched last, after the quiet two are observed). */
#define AT_NS_STAGEC_HOOK_COUNT 3u
extern const uint8_t at_ns_stagec_order[AT_NS_STAGEC_HOOK_COUNT];

/* User-capture throttling in hook context (may run at DPC level):
 * Attach always captures; other hooks capture on their first call
 * and then once per 1024 calls, and only while no user is known.
 * v3 parsed 4 candidate pointers on EVERY hook call, including
 * hot Xmit/GetLinkState during Aurora profile-cache load. */
bool at_ns_capture_due(uint32_t hook_index, uint32_t hook_count,
		       uint32_t user_count);
#define AT_NS_DETOUR_COUNT 10u
#define AT_NS_STAGEA_NONE 10u /* inflight sentinel: none */
bool at_ns_stagea_due(uint32_t start_ms, uint32_t now_ms);

/* Install order (positions into the hook table): quiet hooks first,
 * hot hooks last. SetUnicast, GetOpt, SetOpt, UpdateMcast, Flush,
 * Detach, GetLinkState, GetStats, Xmit, Attach. */
extern const uint8_t at_ns_stagea_order[AT_NS_DETOUR_COUNT];

/* Stage gates. A/B are pass-through forever (B adds the mirror
 * window); only C activates/claims/forwards. There is no legacy
 * stage-0 activation in Tether360. */
bool at_ns_stage_passthrough(uint32_t stage);
bool at_ns_stagec_ready(uint32_t stage, bool link_ready,
			uint32_t stagea_state, bool active, bool failed);

/* Link gate for Stage B arm / Stage C activation: RNDIS session
 * CONNECTED with a live DHCP lease, gateway MAC known, and at
 * least one ping reply from the phone gateway. No WPA/keys exist
 * on this link; DHCP+ARP+ping is the whole proof. */
bool at_ns_link_ready(bool present, uint32_t ip, uint32_t dhcp_state,
		      bool gw_mac_known, uint32_t ping_replies);

/* Stage B mirror: only outbound IPv4/ICMP test frames. ARP and
 * DHCP are never mirrored while Ethernet carries (a second ARP/
 * DHCP identity would fight the Ethernet lease). */
#define AT_NS_STAGEB_WINDOW_MS 600000u
#define AT_NS_STAGEB_MIRROR_CAP 512u
bool at_ns_stageb_mirror_worthy(uint32_t ethertype, uint32_t ip_proto,
				uint32_t src_port, uint32_t dst_port);
bool at_ns_stageb_window_open(uint32_t start_ms, uint32_t now_ms);

/* Stage C auto-revert: due 120 s after activation/link-up with no
 * verified forwarding (relevant inbound delivered to XNet AND a
 * later outbound XNet frame forwarded). Wrap-safe subtraction. */
#define AT_NS_STAGE_C_REVERT_MS 120000u
bool at_ns_revert_due(uint32_t activated_ms, uint32_t now_ms,
		      bool verified);

/* Detour progress state, persisted as
 * "v2 inflight=N blacklist=0xNNN done=0xNNN" (order positions
 * 0..9, inflight=10 none, masks per position). Only v2-tagged
 * state counts: AnyWiFi360's done mask must not skip detours in
 * this different binary, so the first v2 Stage A run remaps all
 * 10. A freeze leaves inflight=N; next boot blacklists N. */
void at_ns_detour_state_parse(const char *buf, uint32_t len,
			      uint32_t *inflight, uint32_t *blacklist,
			      uint32_t *done);

/* Verified-inbound relevance (auto-revert): an inbound frame counts
 * only if XNet could act on it: unicast to us (dest_class 1), or
 * broadcast ARP, or broadcast DHCP server->client. Unrelated
 * broadcast/multicast and promiscuous traffic never count. The
 * caller additionally excludes the plugin's own ping replies and
 * requires a subsequent outbound XNet frame. Behind the phone's
 * NAT this is outbound-initiated proof (DHCP/ARP exchange), never
 * LAN reachability. */
bool at_ns_inbound_relevant(const uint8_t *eth, uint32_t len,
			    uint32_t dest_class);

/* True if frame is an ICMP echo reply carrying the plugin ping id
 * (plugin-originated traffic must not verify forwarding). */
bool at_ns_is_plugin_ping_reply(const uint8_t *eth, uint32_t len,
				uint16_t ping_id);

/* ---- v5: post-revert recovery + users=0 ----
 * v4 console forensics (2026-12-22): Stage C activated, forwarded
 * 30 title frames, auto-reverted, but Ethernet/FTP never recovered
 * until manual reboot; NicXmit count stuck at 74 after revert
 * (title stack stopped transmitting entirely). Code audit: while
 * ACTIVE the Xmit hook ate EVERY plausible frame (sender unknown ->
 * queue copy, return 0, never call original, no XmitComplete), so
 * FTP's own replies were diverted to the phone and 30 uncompleted
 * frames wedged the title TX pool. The XAM UsbEnet claim bit also
 * stayed set after revert (claimed=1 in periodic status).
 * users=0 in every version: g_NicEmac+0/+4 and NicXmit a0 are
 * 0x3A0C6B88 (title memory) on hardware, but user/attach/callback
 * validation only accepted kernel-range pointers (>= 0x80000000),
 * so walk/capture rejected the real user object every time. */

/* Plausible data pointer for CNicUser / attach info / ctx:
 * aligned, in the spans the console actually uses (system heap
 * 0x30000000-0x3FFFFFFF where the hw user object 0x3A0C6B88
 * lives, 64 KiB system range, or image data). Callbacks are
 * code and stay in the XEX/kernel image span only — widening
 * data validation must never widen what we call through. The
 * shell additionally MmIsAddressValid-checks every dereference. */
bool at_ns_user_ptr_plausible(uint32_t p);
bool at_ns_code_ptr_plausible(uint32_t p);

/* NIC_ATTACH_INFO field validation (pure part): exact recorded
 * masks only, small flags, every callback plausible, ctx 0 or
 * plausible. Title-range callbacks/ctx are accepted (v5 fix);
 * anything else is rejected so accidental kernel/title data
 * matching by chance is never called through. */
bool at_ns_attach_info_fields_valid(uint32_t flags, uint32_t mask,
				    uint32_t ctx, uint32_t recv_cb,
				    uint32_t xmit_complete_cb,
				    uint32_t link_cb);

/* Stage C Xmit decision while ACTIVE+link. The invariant v5
 * restores: a frame is NEVER eaten without completion, and no
 * guessed callback is ever called (XmitComplete's argument —
 * frame ptr vs descriptor base — is unproven on hardware).
 * Recognised frame -> queue a copy to the phone AND call the
 * original, so the built-in NIC carries + completes it and
 * Ethernet/FTP survive ACTIVE and revert (mirror-complete;
 * v4 ate 30 uncompleted frames and NicXmit never fired again).
 * Completion-callback-only forwarding is a later variable,
 * after link+RX are proven. Not active / no link /
 * unrecognised frame -> original only. sender_known is kept
 * for counters/diagnostics. */
enum at_ns_xmit_action {
	AT_NS_XMIT_ORIGINAL = 0,      /* call original only */
	AT_NS_XMIT_FORWARD_ORIGINAL   /* queue copy + call original */
};
uint32_t at_ns_xmit_decide(bool active, bool link_active,
			   bool frame_recognised, bool sender_known);

/* NicGetLinkState shapes (hardware: a0 is an interface mask,
 * 0x3 Emac|Wireless before claim, 0xB after claim; a0 == 8 alone
 * has never been observed). Exact UsbEnet query (a0 == 8, or
 * a1 == 8 with a0 a registered user) -> answer our link state.
 * Mask query including UsbEnet -> call the original for the
 * Ethernet answer and merge our link bit in; never mask the
 * built-in NIC's answer the way v4 did (returned bare 0x10000
 * for the whole 0xB mask). Mask without UsbEnet -> original. */
enum at_ns_linkstate_action {
	AT_NS_LINKSTATE_ORIGINAL = 0, /* call original, return as-is */
	AT_NS_LINKSTATE_ANSWER,       /* return our link state */
	AT_NS_LINKSTATE_MERGE         /* original | our link bit */
};
uint32_t at_ns_linkstate_decide(uint32_t a0, uint32_t a1,
				bool a0_is_user, bool link_active);
#define AT_NS_LINKSTATE_UP 0x00010000u /* hw-observed encoding */

/* XAM NIC flags claim/unclaim: only touch the word when it looks
 * like interface bits (subset of 0x1B: Emac|Wireless|UsbEnet|Kd).
 * Unclaim clears only the UsbEnet bit we set; anything else is
 * returned unchanged with *ok=false so the shell logs and leaves
 * the word alone. */
uint32_t at_ns_xam_claim(uint32_t flags, bool *ok);
uint32_t at_ns_xam_unclaim(uint32_t flags, bool *ok);

/* ---- v8.2 TX queue accounting (counters only) ----
 * Hardware eth-in verdict: 38 queued frames all drained
 * LOCAL_ONLY (21 ARP to a LAN peer, 17 multicast), sent=0
 * was correct, but the old counters could not prove it:
 * completed/no-complete were dead (never incremented),
 * queued was cumulative with no depth gauge, and a LAN
 * bulk skip in the hook was counted as mirrored. This
 * struct is the single accounting the shell logs:
 *   invariant: queued == drained + depth + flushed
 * at any quiescent snapshot. drained counts slots picked
 * by the drain (any NAT action); local_only/nat_drop/
 * reply_title split the Stage C drain actions (action
 * values mirror nat.h AT_NAT_TX_* without including it);
 * orig_* counts NicXmit original calls and their returns
 * (the mirror-complete completion evidence, replacing the
 * dead completed/no-complete pair); skip_lan_hook counts
 * hook LAN-bulk skips, which are NOT queued/mirrored.
 * All updates are atomic RMWs: enqueue/orig/skip run in
 * hook (DPC) context, drain/flush on the plugin thread.
 * No classification or gating decision reads these. */
typedef struct {
	uint32_t queued;       /* copies enqueued (cumulative) */
	uint32_t drained;      /* slots picked by drain */
	uint32_t flushed;      /* ready slots flushed undrained */
	uint32_t depth;        /* gauge: ready slots now */
	uint32_t depth_highwater;
	uint32_t local_only;   /* drain action LOCAL_ONLY */
	uint32_t nat_drop;     /* drain action DROP */
	uint32_t reply_title;  /* drain action REPLY_TO_TITLE */
	uint32_t orig_called;  /* NicXmit original calls */
	uint32_t orig_ret0;
	uint32_t orig_ret_nz;
	uint32_t skip_lan_hook; /* LAN bulk not queued in hook */
} AtTxAccounting;
void at_tx_acct_enqueue(AtTxAccounting *a);
void at_tx_acct_drain(AtTxAccounting *a);
void at_tx_acct_flush(AtTxAccounting *a);
/* nat_action: AT_NAT_TX_* value (0 local, 1 forward,
 * 2 reply, 3 drop); forward counts nothing here (sent/
 * failed are the shell's phone-TX counters). */
void at_tx_acct_action(AtTxAccounting *a, uint32_t nat_action);
void at_tx_acct_orig(AtTxAccounting *a, uint32_t ret);
void at_tx_acct_skip_lan(AtTxAccounting *a);
/* queued - drained - depth - flushed from a retried
 * snapshot (0 when consistent; a hook enqueue racing the
 * snapshot can still leave a small transient residual). */
int32_t at_tx_acct_residual(const AtTxAccounting *a);

#endif

/* v7.2 Flow B GetLinkState: wired evidence (below) + phone
 * fresh + Stage C ACTIVE -> wired-class shape 0x0001000B for
 * every a0 except exact UsbEnet (8 -> UP). No evidence returns
 * orig unchanged: never mask Ethernet-in. */
bool at_ns_flowb_wired(bool active, bool phone_fresh, bool probe_down,
		       bool title_phone, bool gate_open,
		       bool lan_frames_seen);
/* Strong Ethernet-out evidence releasing the revert clock:
 * probe down, title on phone lease, or R0 repeat gate open.
 * Mere absence of LAN frames does NOT release it. */
bool at_ns_revert_clock_release(bool probe_down, bool title_phone,
				bool gate_open);
uint32_t at_ns_linkstate_flowb(uint32_t a0, uint32_t orig_ret,
			       bool eth_up, bool phone_connected,
			       bool stagec_active);
/* v7.1 queue fairness: of a 16-frame drain budget, prio may use
 * at most 12 when bulk is queued (bulk always progresses). */
uint32_t at_ns_queue_prio_budget(uint32_t budget, bool bulk_queued);
/* v8.3 throughput: completion-wait step (us) by elapsed wait.
 * Fine steps early (bulk completions land sub-ms), coarse
 * later so long control timeouts do not busy-wait. Pure so
 * the policy is host-tested; the shell owns the delay. */
uint32_t at_wait_step_us(uint32_t elapsed_us);
/* v8.3 TX drain budget per pump call (frames). Raised
 * 16 -> 32 with the wait-step fix; prio reserve scales
 * in at_ns_queue_prio_budget so bulk always progresses. */
#define AT_TX_DRAIN_BUDGET 32u

/* ---- v7.3 freshness / verified / registry pure helpers ---- */
/* Recency, wrap-safe: seen && age <= window. Future stamps
 * (clock step) count as fresh, never as ancient. */
bool at_ns_recent(bool seen, uint32_t last_ms, uint32_t now_ms,
		  uint32_t window_ms);
/* Phone freshness (F4): cumulative link-ready facts AND a ping
 * reply within 30 s AND a DHCP ACK whose lease has not expired
 * (+30 s grace). Tethering-off with USB still plugged goes
 * stale <=30 s after the last ping reply. */
#define AT_NS_PHONE_FRESH_MS 30000u
#define AT_NS_LAN_RECENT_MS 60000u
bool at_ns_phone_fresh(bool present, uint32_t ip, uint32_t dhcp_state,
		       bool gw_mac_known, bool ping_seen,
		       uint32_t last_ping_ms, bool ack_seen,
		       uint32_t ack_ms, uint32_t lease_s, uint32_t now_ms);
/* Revert-clock release rising edge (F3): verified/extension
 * snapshots reset exactly here, so Ethernet-in DNS credit can
 * never disarm the blind-pull auto-revert. */
bool at_ns_release_rising(bool prev_release, bool now_release);
/* Extension credit (F3/F6): only post-delivery/post-TX data
 * counter deltas count; caller passes shell counters that
 * increment after delivery/TX success, never raw NAT counters. */
bool at_ns_extension_credit(uint32_t snap_tx, uint32_t cur_tx,
			    uint32_t snap_rx, uint32_t cur_rx);
/* DHCP verified-credit (bug-track gap): a title DHCP ACK
 * (msgtype 5) actually delivered to an XNet user, with
 * Ethernet-out release evidence and no force-revert, is
 * the verified inbound half -- the phone answered the
 * title through us. OFFER/NAK, undelivered ACKs, locally
 * generated identity answers (never on this rx path) and
 * pre-release (Ethernet-in) ACKs earn nothing. Verified
 * still requires a later outbound NAT-forwarded frame;
 * the ACK alone only earns extension credit. */
bool at_ns_dhcp_ack_credit(uint32_t dhcp_msgtype, bool delivered,
			   bool release_evidence, bool force_revert);
/* Registry (F5): duplicate re-register refreshes reg_ms;
 * eviction victim must still be the validated identity. */
uint32_t at_ns_reg_refresh_ms(uint32_t now_ms);
bool at_ns_user_identity_eq(uint32_t user1, uint32_t attach1,
			    uint32_t recv1, uint32_t link1, uint32_t xcomp1,
			    uint32_t user2, uint32_t attach2,
			    uint32_t recv2, uint32_t link2, uint32_t xcomp2);

/* ---- v8 log-forensics fixes (v8-ui-flowB.log) ----
 * Boot 810-1267: ACTIVE users=1 verified=0, title switch to
 * the Manager unregistered the only user (line 1121), title
 * DISCOVERs were bridged to the phone (tx_dhcp_bridge=7) and
 * authenticated OFFERs came back (rx_dhcp_deliv=7) but could
 * not be delivered (rx delivered=0, no-user=7), so no ACK,
 * no data NAT, no extension credit, AUTO-REVERT at line 1189
 * under the panel. An OFFER that NAT authenticated (title
 * chaddr + outstanding xid + phone server + phone-subnet
 * yiaddr, nat.c) proves the phone answered through us, so it
 * earns EXTENSION credit (one more revert window for a user
 * to re-register and finish the exchange) even undelivered.
 * It must NOT latch the verified inbound half: with zero
 * delivery the title never saw the lease, and a later
 * outbound REQUEST/DISCOVER forward would otherwise verify
 * forwarding that never reached XNet (P1). The verified
 * half requires actual delivery to a user (below), or a
 * later delivered data frame (the shell's data path latches
 * it independently). Both credits stay gated on
 * Ethernet-out release evidence and never under
 * force-revert (the force proof must still revert). */
bool at_ns_dhcp_path_credit(uint32_t dhcp_msgtype, bool authenticated,
			    bool release_evidence, bool force_revert);
/* Verified inbound half from DHCP: authenticated OFFER/ACK
 * actually delivered to >=1 XNet user. Undelivered earns
 * extension only (above), never this. */
bool at_ns_dhcp_verified_credit(uint32_t dhcp_msgtype,
				bool authenticated, bool delivered,
				bool release_evidence,
				bool force_revert);
/* Title-switch grace: opening the Manager (or any title)
 * while ACTIVE-but-unverified re-arms the 120 s window so
 * the panel cannot be reverted under the user before the
 * new title's stack generates traffic. Capped per link-up
 * so title-hopping cannot defer a genuinely dead path
 * forever; force-revert and verified paths get no grace. */
#define AT_NS_TITLE_SWITCH_GRACE_MAX 4u
bool at_ns_title_switch_grace(bool active, bool link_active,
			      bool verified, bool force_revert,
			      uint32_t grace_count);
/* ACTIVE with zero registered users: re-walk cadence. The
 * old 60 s throttle (plus a 10 s status gate) could leave
 * users=0 for most of the 120 s revert window after a
 * title switch unregistered the sole user. */
#define AT_NS_USERS0_WALK_MS 15000u
bool at_ns_users0_walk_due(uint32_t last_walk_ms, uint32_t now_ms,
			   bool active, uint32_t user_count);
/* Revert clock runs only once the phone link is ready
 * (CONNECTED lease+gw+ping) AND release evidence exists;
 * activation can precede the CONNECTED stage print while
 * Ethernet is in and title IP is still LAN (log 1040-1122),
 * and that time must not consume the 120 s window. Force
 * file runs regardless (staged proof). */
bool at_ns_revert_clock_runs(bool link_ready, bool release,
			     bool force_revert);
/* Log rotation must key on estimated file size, not bytes
 * appended this boot: a 200 KB log at boot plus 256 KB of
 * appends reached ~456 KB before rotating (boot-only
 * rotation already let it reach 290 KB, log line 1). */
bool at_ns_log_rotate_due(uint32_t file_bytes, uint32_t max_bytes);
/* Log ring truncation: bytes to drop from the front so at
 * most keep_bytes remain, aligned forward to a line
 * boundary (snapshot must not start mid-line). Returns
 * len (drop all) when no boundary exists in the kept span. */
uint32_t at_ns_log_ring_drop(const char *buf, uint32_t len,
			     uint32_t keep_bytes);
