// SPDX-License-Identifier: GPL-3.0-or-later
// See netstack_core.h. Pure helpers ported from AnyWiFi360's
// v53-v73 netstack block (same decisions, host-tested here).
#include "netstack_core.h"

const uint8_t at_ns_stagea_order[AT_NS_DETOUR_COUNT] = {
	0, 8, 9, 4, 5, 2, 6, 7, 3, 1
};

uint32_t at_ns_parse_stage(const char *buf, uint32_t len)
{
	for (uint32_t i = 0; i < len; i++) {
		char ch = buf[i];
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			continue;
		if (ch >= 'a' && ch <= 'c')
			ch = (char)(ch - 'a' + 'A');
		if (ch >= 'A' && ch <= 'C')
			return (uint32_t)(ch - 'A' + 1);
		return 0;
	}
	return 0;
}

uint32_t at_ns_parse_strikes(const char *buf, uint32_t len, bool exists)
{
	if (!exists)
		return 0;
	uint32_t i = 0;
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' ||
			   buf[i] == '\r' || buf[i] == '\n'))
		i++;
	if (i >= len)
		return 0;
	if (buf[i] < '0' || buf[i] > '9')
		return 2;
	uint32_t v = 0;
	while (i < len && buf[i] >= '0' && buf[i] <= '9') {
		v = v * 10u + (uint32_t)(buf[i] - '0');
		if (v > 99u)
			v = 99u;
		i++;
	}
	return v;
}

uint32_t at_ns_marker_state(const char *buf, uint32_t len)
{
	uint32_t i = 0;
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' ||
			   buf[i] == '\r' || buf[i] == '\n'))
		i++;
	if (i + 2 < len && (buf[i] == 'v' || buf[i] == 'V') &&
	    buf[i + 1] >= '0' && buf[i + 1] <= '9') {
		while (i < len && buf[i] != ' ' && buf[i] != '\t' &&
		       buf[i] != '\r' && buf[i] != '\n')
			i++;
		while (i < len && (buf[i] == ' ' || buf[i] == '\t'))
			i++;
	}
	static const char word[] = "RISKY";
	for (uint32_t k = 0; k < 5; k++) {
		if (i + k >= len)
			return 0;
		char ch = buf[i + k];
		if (ch >= 'a' && ch <= 'z')
			ch = (char)(ch - 'a' + 'A');
		if (ch != word[k])
			return 0;
	}
	if (i + 5 < len) {
		char ch = buf[i + 5];
		if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
		    (ch >= '0' && ch <= '9'))
			return 0;
	}
	return 1;
}

void at_ns_boot_guard_decide(bool marker_present, uint32_t strikes,
			     uint32_t *new_strikes, bool *disable_boot,
			     bool *safe_mode)
{
	*new_strikes = marker_present ? strikes + 1u : strikes;
	*safe_mode = *new_strikes >= 2u;
	*disable_boot = marker_present || *safe_mode;
}

bool at_ns_stagea_due(uint32_t start_ms, uint32_t now_ms)
{
	return now_ms - start_ms >= AT_NS_STAGEA_DELAY_MS;
}
bool at_ns_stage_due(uint32_t stage, uint32_t start_ms, uint32_t now_ms)
{
	uint32_t delay = stage == 3u ? AT_NS_STAGEC_DELAY_MS
				     : AT_NS_STAGEA_DELAY_MS;
	return now_ms - start_ms >= delay;
}

bool at_ns_stagec_install_due(uint32_t start_ms, uint32_t now_ms,
			      uint32_t title_stable_ms)
{
	uint32_t elapsed = now_ms - start_ms; /* wrap-safe */
	if (elapsed >= AT_NS_STAGEC_DELAY_CAP_MS)
		return true; /* title signal missing: do not wait forever */
	return elapsed >= AT_NS_STAGEC_DELAY_MS &&
		title_stable_ms >= AT_NS_STAGEC_TITLE_STABLE_MS;
}

const uint8_t at_ns_stagec_order[AT_NS_STAGEC_HOOK_COUNT] = {
	9, 6, 8 /* Attach, GetLinkState, Xmit (stagea positions) */
};

bool at_ns_stagec_hook_wanted(uint32_t hook_index)
{
	return hook_index == AT_NS_HOOK_ATTACH ||
		hook_index == AT_NS_HOOK_GETLINK ||
		hook_index == AT_NS_HOOK_XMIT;
}

bool at_ns_capture_due(uint32_t hook_index, uint32_t hook_count,
		       uint32_t user_count)
{
	(void)user_count;
	/* v7.1: Attach always (stale user must be replaceable);
	 * Xmit sparse even with a user (title switch capture). */
	if (hook_index == AT_NS_HOOK_ATTACH)
		return true;
	if (hook_index == AT_NS_HOOK_XMIT)
		return hook_count == 1u || (hook_count & 0x3FFu) == 0u;
	return user_count == 0u &&
		(hook_count == 1u || (hook_count & 0x3FFu) == 0u);
}
bool at_ns_flowb_wired(bool active, bool phone_fresh, bool probe_down,
		       bool title_phone, bool gate_open,
		       bool lan_frames_seen)
{
	if (!active || !phone_fresh)
		return false;
	/* Combined evidence, not blind probe alone (R4): probe
	 * down, phone lease, R0 repeat gate, or ACTIVE+CONNECTED
	 * with no LAN frames seen (Ethernet-out boot shape). */
	return probe_down || title_phone || gate_open ||
		!lan_frames_seen;
}
bool at_ns_revert_clock_release(bool probe_down, bool title_phone,
				bool gate_open)
{
	return probe_down || title_phone || gate_open;
}
uint32_t at_ns_linkstate_flowb(uint32_t a0, uint32_t orig_ret,
			       bool eth_up, bool phone_connected,
			       bool stagec_active)
{
	if (eth_up || !phone_connected || !stagec_active)
		return orig_ret;
	if (a0 == 8u)
		return AT_NS_LINKSTATE_UP;
	/* Consistent wired shape for a0 0/1/2/3/11 alike. */
	return orig_ret | 0x0001000Bu;
}
uint32_t at_ns_queue_prio_budget(uint32_t budget, bool bulk_queued)
{
	if (!bulk_queued || budget <= 4u)
		return budget;
	return budget - budget / 4u; /* reserve 1/4 for bulk */
}

uint32_t at_wait_step_us(uint32_t elapsed_us)
{
	if (elapsed_us < 2000u)
		return 100u;
	if (elapsed_us < 20000u)
		return 250u;
	return 1000u;
}

bool at_ns_stage_passthrough(uint32_t stage)
{
	return stage == 1u || stage == 2u;
}

bool at_ns_stagec_ready(uint32_t stage, bool link_ready,
			uint32_t stagea_state, bool active, bool failed)
{
	return stage == 3u && link_ready && stagea_state == 3u &&
		!active && !failed;
}

bool at_ns_link_ready(bool present, uint32_t ip, uint32_t dhcp_state,
		      bool gw_mac_known, uint32_t ping_replies)
{
	return present && ip != 0u && dhcp_state == 4u && gw_mac_known &&
		ping_replies > 0u;
}

bool at_ns_stageb_mirror_worthy(uint32_t ethertype, uint32_t ip_proto,
				uint32_t src_port, uint32_t dst_port)
{
	if (ethertype == 0x0806u)
		return false; /* ARP: never mirror */
	if (ip_proto == 17u && (src_port == 67u || src_port == 68u ||
				dst_port == 67u || dst_port == 68u))
		return false; /* DHCP: never mirror */
	return ethertype == 0x0800u && ip_proto == 1u; /* ICMP only */
}

bool at_ns_stageb_window_open(uint32_t start_ms, uint32_t now_ms)
{
	return now_ms - start_ms < AT_NS_STAGEB_WINDOW_MS;
}

bool at_ns_revert_due(uint32_t activated_ms, uint32_t now_ms, bool verified)
{
	return !verified &&
		now_ms - activated_ms >= AT_NS_STAGE_C_REVERT_MS;
}

static uint32_t parse_u32(const char *buf, uint32_t len, uint32_t *i)
{
	uint32_t v = 0;
	bool any = false;
	if (*i + 2 <= len && buf[*i] == '0' &&
	    (buf[*i + 1] == 'x' || buf[*i + 1] == 'X')) {
		*i += 2;
		while (*i < len) {
			char ch = buf[*i];
			uint32_t d;
			if (ch >= '0' && ch <= '9')
				d = (uint32_t)(ch - '0');
			else if (ch >= 'a' && ch <= 'f')
				d = (uint32_t)(ch - 'a' + 10);
			else if (ch >= 'A' && ch <= 'F')
				d = (uint32_t)(ch - 'A' + 10);
			else
				break;
			v = v * 16u + d;
			any = true;
			(*i)++;
			if (v > 0xFFFFu)
				v = 0xFFFFu;
		}
		return any ? v : 0xFFFFFFFFu;
	}
	while (*i < len && buf[*i] >= '0' && buf[*i] <= '9') {
		v = v * 10u + (uint32_t)(buf[*i] - '0');
		any = true;
		(*i)++;
		if (v > 0xFFFFu)
			v = 0xFFFFu;
	}
	return any ? v : 0xFFFFFFFFu;
}

static bool key_at(const char *buf, uint32_t len, uint32_t i,
		   const char *key)
{
	uint32_t k = 0;
	while (key[k]) {
		if (i + k >= len || buf[i + k] != key[k])
			return false;
		k++;
	}
	return true;
}

void at_ns_detour_state_parse(const char *buf, uint32_t len,
			      uint32_t *inflight, uint32_t *blacklist,
			      uint32_t *done)
{
	*inflight = AT_NS_STAGEA_NONE;
	*blacklist = 0;
	*done = 0;
	if (!key_at(buf, len, 0, "v2 "))
		return;
	for (uint32_t i = 0; i < len; i++) {
		uint32_t j, v;
		if (key_at(buf, len, i, "inflight=")) {
			j = i + 9;
			v = parse_u32(buf, len, &j);
			if (v <= AT_NS_STAGEA_NONE)
				*inflight = v;
		} else if (key_at(buf, len, i, "blacklist=")) {
			j = i + 10;
			v = parse_u32(buf, len, &j);
			if (v != 0xFFFFFFFFu)
				*blacklist = v & 0x3FFu;
		} else if (key_at(buf, len, i, "done=")) {
			j = i + 5;
			v = parse_u32(buf, len, &j);
			if (v != 0xFFFFFFFFu)
				*done = v & 0x3FFu;
		}
	}
	*done &= ~*blacklist;
}

bool at_ns_inbound_relevant(const uint8_t *eth, uint32_t len,
			    uint32_t dest_class)
{
	if (!eth || len < 14u)
		return false;
	if (dest_class == 1u)
		return true; /* unicast to us (own -> title translated) */
	if (dest_class != 4u)
		return false; /* multicast/promiscuous never verify */
	uint32_t ethertype = (uint32_t)((eth[12] << 8) | eth[13]);
	if (ethertype == 0x0806u)
		return true; /* broadcast ARP */
	if (ethertype == 0x0800u && len >= 34u && (eth[14] >> 4) == 4u) {
		uint32_t ihl = (uint32_t)(eth[14] & 0x0Fu) * 4u;
		if (ihl >= 20u && eth[23] == 17u &&
		    len >= 14u + ihl + 4u) {
			const uint8_t *udp = eth + 14u + ihl;
			uint32_t sport = (uint32_t)((udp[0] << 8) | udp[1]);
			uint32_t dport = (uint32_t)((udp[2] << 8) | udp[3]);
			return sport == 67u && dport == 68u; /* DHCP reply */
		}
	}
	return false;
}

bool at_ns_is_plugin_ping_reply(const uint8_t *eth, uint32_t len,
				uint16_t ping_id)
{
	if (!eth || len < 42u)
		return false;
	uint32_t ethertype = (uint32_t)((eth[12] << 8) | eth[13]);
	if (ethertype != 0x0800u || (eth[14] >> 4) != 4u)
		return false;
	uint32_t ihl = (uint32_t)(eth[14] & 0x0Fu) * 4u;
	if (ihl < 20u || eth[23] != 1u || len < 14u + ihl + 8u)
		return false;
	const uint8_t *icmp = eth + 14u + ihl;
	return icmp[0] == 0u &&
		(uint32_t)((icmp[4] << 8) | icmp[5]) == ping_id;
}

/* ---- v5 pure logic (see header for the v4 forensics) ---- */
bool at_ns_user_ptr_plausible(uint32_t p)
{
	if ((p & 3u) != 0u)
		return false;
	return (p >= 0x30000000u && p < 0x40000000u) || /* system heap */
		(p >= 0x70000000u && p < 0x7F000000u) || /* 64K system */
		(p >= 0x80000000u && p < 0xA0000000u);   /* image data */
}

bool at_ns_code_ptr_plausible(uint32_t p)
{
	return p >= 0x80000000u && p < 0xA0000000u && (p & 3u) == 0u;
}

bool at_ns_attach_info_fields_valid(uint32_t flags, uint32_t mask,
				    uint32_t ctx, uint32_t recv_cb,
				    uint32_t xmit_complete_cb,
				    uint32_t link_cb)
{
	if (mask != 0x1Au && mask != 0x14u)
		return false; /* title / xbdm masks only, exact */
	if (flags > 0xFFFFu)
		return false;
	if (!at_ns_code_ptr_plausible(recv_cb) ||
	    !at_ns_code_ptr_plausible(xmit_complete_cb) ||
	    !at_ns_code_ptr_plausible(link_cb))
		return false;
	if (ctx && !at_ns_user_ptr_plausible(ctx))
		return false;
	return true;
}

uint32_t at_ns_xmit_decide(bool active, bool link_active,
			   bool frame_recognised, bool sender_known)
{
	if (!active || !link_active || !frame_recognised)
		return AT_NS_XMIT_ORIGINAL;
	(void)sender_known; /* counters only in v5 */
	/* Mirror-complete: copy to phone, original completes. */
	return AT_NS_XMIT_FORWARD_ORIGINAL;
}

uint32_t at_ns_linkstate_decide(uint32_t a0, uint32_t a1,
				bool a0_is_user, bool link_active)
{
	if (a0 == 8u || (a1 == 8u && a0_is_user))
		return AT_NS_LINKSTATE_ANSWER;
	if ((a0 & 0x08u) && link_active)
		return AT_NS_LINKSTATE_MERGE;
	return AT_NS_LINKSTATE_ORIGINAL;
}

uint32_t at_ns_xam_claim(uint32_t flags, bool *ok)
{
	*ok = flags != 0u && (flags & ~0x1Bu) == 0u;
	return *ok ? (flags | 0x08u) : flags;
}

uint32_t at_ns_xam_unclaim(uint32_t flags, bool *ok)
{
	*ok = flags != 0u && (flags & ~0x1Bu) == 0u;
	return *ok ? (flags & ~0x08u) : flags;
}

bool at_ns_recent(bool seen, uint32_t last_ms, uint32_t now_ms,
		  uint32_t window_ms)
{
	if (!seen)
		return false;
	return (int32_t)(now_ms - last_ms) <= (int32_t)window_ms;
}
bool at_ns_phone_fresh(bool present, uint32_t ip, uint32_t dhcp_state,
		       bool gw_mac_known, bool ping_seen,
		       uint32_t last_ping_ms, bool ack_seen,
		       uint32_t ack_ms, uint32_t lease_s, uint32_t now_ms)
{
	uint32_t lease_ms;
	if (!at_ns_link_ready(present, ip, dhcp_state, gw_mac_known,
			      ping_seen ? 1u : 0u))
		return false;
	if (!at_ns_recent(ping_seen, last_ping_ms, now_ms,
			  AT_NS_PHONE_FRESH_MS))
		return false;
	if (!ack_seen)
		return false;
	lease_ms = (lease_s ? lease_s : 3600u) * 1000u;
	if (lease_ms < 60000u)
		lease_ms = 60000u;
	if (lease_ms > 86400000u)
		lease_ms = 86400000u;
	return at_ns_recent(true, ack_ms, now_ms, lease_ms + 30000u);
}
bool at_ns_release_rising(bool prev_release, bool now_release)
{
	return now_release && !prev_release;
}
bool at_ns_extension_credit(uint32_t snap_tx, uint32_t cur_tx,
			    uint32_t snap_rx, uint32_t cur_rx)
{
	return cur_tx > snap_tx || cur_rx > snap_rx;
}
bool at_ns_dhcp_ack_credit(uint32_t dhcp_msgtype, bool delivered,
			   bool release_evidence, bool force_revert)
{
	return dhcp_msgtype == 5u && delivered && release_evidence &&
	       !force_revert;
}
uint32_t at_ns_reg_refresh_ms(uint32_t now_ms)
{
	return now_ms;
}
bool at_ns_user_identity_eq(uint32_t user1, uint32_t attach1,
			    uint32_t recv1, uint32_t link1, uint32_t xcomp1,
			    uint32_t user2, uint32_t attach2,
			    uint32_t recv2, uint32_t link2, uint32_t xcomp2)
{
	return attach1 != 0 && attach1 == attach2 && user1 == user2 &&
		recv1 == recv2 && link1 == link2 && xcomp1 == xcomp2;
}

bool at_ns_dhcp_path_credit(uint32_t dhcp_msgtype, bool authenticated,
			    bool release_evidence, bool force_revert)
{
	return (dhcp_msgtype == 2u || dhcp_msgtype == 5u) &&
		authenticated && release_evidence && !force_revert;
}
bool at_ns_dhcp_verified_credit(uint32_t dhcp_msgtype,
				bool authenticated, bool delivered,
				bool release_evidence,
				bool force_revert)
{
	return delivered && at_ns_dhcp_path_credit(dhcp_msgtype,
						   authenticated,
						   release_evidence,
						   force_revert);
}
bool at_ns_title_switch_grace(bool active, bool link_active,
			      bool verified, bool force_revert,
			      uint32_t grace_count)
{
	return active && link_active && !verified && !force_revert &&
		grace_count < AT_NS_TITLE_SWITCH_GRACE_MAX;
}
bool at_ns_users0_walk_due(uint32_t last_walk_ms, uint32_t now_ms,
			   bool active, uint32_t user_count)
{
	return active && user_count == 0u &&
		now_ms - last_walk_ms >= AT_NS_USERS0_WALK_MS;
}
bool at_ns_revert_clock_runs(bool link_ready, bool release,
			     bool force_revert)
{
	return force_revert || (link_ready && release);
}
bool at_ns_log_rotate_due(uint32_t file_bytes, uint32_t max_bytes)
{
	return max_bytes != 0u && file_bytes > max_bytes;
}
uint32_t at_ns_log_ring_drop(const char *buf, uint32_t len,
			     uint32_t keep_bytes)
{
	if (!buf || len <= keep_bytes)
		return 0;
	uint32_t drop = len - keep_bytes;
	while (drop < len && buf[drop - 1u] != '\n')
		drop++;
	return drop;
}

/* ---- v8.2 TX accounting (see netstack_core.h) ---- */
static uint32_t tx_acct_read(const uint32_t *field)
{
	return *(const volatile uint32_t *)field;
}
void at_tx_acct_enqueue(AtTxAccounting *a)
{
	uint32_t depth, hw;
	__sync_fetch_and_add(&a->queued, 1u);
	depth = __sync_add_and_fetch(&a->depth, 1u);
	hw = tx_acct_read(&a->depth_highwater);
	while (depth > hw &&
	       !__sync_bool_compare_and_swap(&a->depth_highwater,
					     hw, depth))
		hw = tx_acct_read(&a->depth_highwater);
}
void at_tx_acct_drain(AtTxAccounting *a)
{
	__sync_fetch_and_add(&a->drained, 1u);
	__sync_fetch_and_sub(&a->depth, 1u);
}
void at_tx_acct_flush(AtTxAccounting *a)
{
	__sync_fetch_and_add(&a->flushed, 1u);
	__sync_fetch_and_sub(&a->depth, 1u);
}
void at_tx_acct_action(AtTxAccounting *a, uint32_t nat_action)
{
	/* AT_NAT_TX_LOCAL_ONLY=0, FORWARD=1,
	 * REPLY_TO_TITLE=2, DROP=3 (nat.h). */
	if (nat_action == 0u)
		__sync_fetch_and_add(&a->local_only, 1u);
	else if (nat_action == 2u)
		__sync_fetch_and_add(&a->reply_title, 1u);
	else if (nat_action == 3u)
		__sync_fetch_and_add(&a->nat_drop, 1u);
}
void at_tx_acct_orig(AtTxAccounting *a, uint32_t ret)
{
	__sync_fetch_and_add(&a->orig_called, 1u);
	if (ret)
		__sync_fetch_and_add(&a->orig_ret_nz, 1u);
	else
		__sync_fetch_and_add(&a->orig_ret0, 1u);
}
void at_tx_acct_skip_lan(AtTxAccounting *a)
{
	__sync_fetch_and_add(&a->skip_lan_hook, 1u);
}
int32_t at_tx_acct_residual(const AtTxAccounting *a)
{
	uint32_t queued = 0, drained = 0, flushed = 0, depth = 0;
	uint32_t attempt;
	for (attempt = 0; attempt < 4u; attempt++) {
		uint32_t q2;
		queued = tx_acct_read(&a->queued);
		drained = tx_acct_read(&a->drained);
		flushed = tx_acct_read(&a->flushed);
		depth = tx_acct_read(&a->depth);
		q2 = tx_acct_read(&a->queued);
		if (q2 == queued &&
		    tx_acct_read(&a->depth) == depth)
			break;
		queued = q2;
	}
	return (int32_t)(queued - drained - depth - flushed);
}
