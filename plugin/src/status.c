// SPDX-License-Identifier: GPL-3.0-or-later
// Tether360 status API implementation. See status.h.
// Integer math only (no FP/VMX in the plugin xex), no
// allocation, no libc beyond the headers in status.h: string
// handling is done by hand so the same file links into the
// resident plugin (shim libc), the Manager and host tests.
#include "status.h"

/* ---- small helpers ---- */

static uint32_t str_len(const char *s)
{
	uint32_t n = 0;
	while (s[n])
		n++;
	return n;
}

static bool str_eq_n(const char *a, uint32_t a_len, const char *b)
{
	uint32_t i;
	if (str_len(b) != a_len)
		return false;
	for (i = 0; i < a_len; i++)
		if (a[i] != b[i])
			return false;
	return true;
}

static void mem_zero(void *p, uint32_t n)
{
	uint8_t *b = (uint8_t *)p;
	uint32_t i;
	for (i = 0; i < n; i++)
		b[i] = 0;
}

static void mem_copy(void *dst, const void *src, uint32_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	uint32_t i;
	for (i = 0; i < n; i++)
		d[i] = s[i];
}

/* 64/32 division by shift-subtract: avoids a libgcc division
 * helper in the plugin and any FP. Called at 1 Hz and in
 * formatting, never on the forwarding path. */
static uint64_t divmod64_32(uint64_t num, uint32_t den, uint32_t *rem)
{
	uint64_t q = 0;
	uint64_t r = 0;
	int i;
	if (!den) {
		if (rem)
			*rem = 0;
		return 0;
	}
	for (i = 63; i >= 0; i--) {
		r = (r << 1) | ((num >> i) & 1u);
		if (r >= den) {
			r -= den;
			q |= (uint64_t)1 << i;
		}
	}
	if (rem)
		*rem = (uint32_t)r;
	return q;
}

/* Bounded writer: tracks would-be length, writes only while
 * room remains (keeping space for the NUL). */
typedef struct {
	char *buf;
	uint32_t cap;
	uint32_t len; /* would-be length excluding NUL */
} Writer;

static void w_char(Writer *w, char c)
{
	if (w->buf && w->cap && w->len + 1 < w->cap)
		w->buf[w->len] = c;
	w->len++;
}

static void w_str(Writer *w, const char *s)
{
	while (*s)
		w_char(w, *s++);
}

static void w_u32(Writer *w, uint32_t v)
{
	char tmp[10];
	uint32_t n = 0;
	if (!v) {
		w_char(w, '0');
		return;
	}
	while (v) {
		tmp[n++] = (char)('0' + (v % 10u));
		v /= 10u;
	}
	while (n)
		w_char(w, tmp[--n]);
}

static void w_u64(Writer *w, uint64_t v)
{
	char tmp[20];
	uint32_t n = 0;
	uint32_t rem;
	if (!v) {
		w_char(w, '0');
		return;
	}
	while (v) {
		v = divmod64_32(v, 10u, &rem);
		tmp[n++] = (char)('0' + rem);
	}
	while (n)
		w_char(w, tmp[--n]);
}

static void w_i32(Writer *w, int32_t v)
{
	if (v < 0) {
		w_char(w, '-');
		/* INT32_MIN-safe negation via unsigned. */
		w_u32(w, (uint32_t)(-(v + 1)) + 1u);
	} else {
		w_u32(w, (uint32_t)v);
	}
}

static void w_hex16(Writer *w, uint16_t v)
{
	static const char hex[] = "0123456789abcdef";
	int i;
	for (i = 12; i >= 0; i -= 4)
		w_char(w, hex[(v >> i) & 0xFu]);
}

static void w_ip(Writer *w, uint32_t ip)
{
	w_u32(w, ip >> 24);
	w_char(w, '.');
	w_u32(w, (ip >> 16) & 0xFFu);
	w_char(w, '.');
	w_u32(w, (ip >> 8) & 0xFFu);
	w_char(w, '.');
	w_u32(w, ip & 0xFFu);
}

static void w_mac(Writer *w, const uint8_t mac[6])
{
	static const char hex[] = "0123456789abcdef";
	uint32_t i;
	for (i = 0; i < 6; i++) {
		if (i)
			w_char(w, ':');
		w_char(w, hex[mac[i] >> 4]);
		w_char(w, hex[mac[i] & 0xFu]);
	}
}

static uint32_t w_finish(Writer *w)
{
	if (w->buf && w->cap) {
		uint32_t end = w->len < w->cap ? w->len : w->cap - 1;
		w->buf[end] = '\0';
		return end;
	}
	return 0;
}

/* One decimal digit of value/unit, integer only, rounded. */
static void w_scaled1(Writer *w, uint64_t value, uint32_t unit)
{
	uint32_t rem;
	uint64_t whole = divmod64_32(value, unit, &rem);
	uint32_t tenth = (uint32_t)(((uint64_t)rem * 10u + unit / 2u) /
				    unit);
	if (tenth == 10u) {
		whole++;
		tenth = 0;
	}
	w_u64(w, whole);
	w_char(w, '.');
	w_char(w, (char)('0' + tenth));
}

/* ---- names ---- */

static const char *const state_names[] = {
	"no_phone", "tethering_off", "connecting", "online", "error"
};
static const char *const reason_names[] = {
	"none", "usb_config", "rndis_init", "dhcp", "arp_gateway",
	"ping_gateway", "no_rndis", "usb_config_failed",
	"endpoint_failed", "rndis_init_failed", "mac_query_failed",
	"filter_failed", "dhcp_failed", "tx_wedged", "ctrl_wedged",
	"link_stale", "safe_mode", "plugin_disabled",
	"forwarding_reverted", "forwarding_disabled",
	"forwarding_failed"
};
static const char *const cmd_names[] = {
	"none", "reconnect", "forwarding_on", "forwarding_off", "reboot"
};
static const char *const cmd_result_names[] = {
	"none", "ok", "ignored_stale", "rejected"
};

const char *at_status_state_name(AtStatusState state)
{
	if ((uint32_t)state >= sizeof state_names / sizeof state_names[0])
		return "error";
	return state_names[state];
}

const char *at_status_reason_name(AtStatusReason reason)
{
	if ((uint32_t)reason >=
	    sizeof reason_names / sizeof reason_names[0])
		return "none";
	return reason_names[reason];
}

const char *at_status_cmd_name(AtStatusCommand cmd)
{
	if ((uint32_t)cmd >= sizeof cmd_names / sizeof cmd_names[0])
		return "none";
	return cmd_names[cmd];
}

const char *at_status_cmd_result_name(AtStatusCommandResult result)
{
	if ((uint32_t)result >=
	    sizeof cmd_result_names / sizeof cmd_result_names[0])
		return "none";
	return cmd_result_names[result];
}

const char *at_status_state_label(AtStatusState state)
{
	switch (state) {
	case AT_STATUS_NO_PHONE: return "No phone";
	case AT_STATUS_TETHERING_OFF: return "Tethering off";
	case AT_STATUS_CONNECTING: return "Connecting";
	case AT_STATUS_ONLINE: return "Online";
	case AT_STATUS_ERROR: return "Error";
	}
	return "Error";
}

const char *at_status_reason_label(AtStatusReason reason)
{
	switch (reason) {
	case AT_STATUS_REASON_NONE: return "";
	case AT_STATUS_REASON_USB_CONFIG:
		return "Reading USB configuration...";
	case AT_STATUS_REASON_RNDIS_INIT:
		return "Starting USB tethering link...";
	case AT_STATUS_REASON_DHCP:
		return "Getting IP address from phone...";
	case AT_STATUS_REASON_ARP_GATEWAY:
		return "Finding phone gateway...";
	case AT_STATUS_REASON_PING_GATEWAY:
		return "Checking phone gateway...";
	case AT_STATUS_REASON_NO_RNDIS:
		return "Enable USB tethering on your phone";
	case AT_STATUS_REASON_USB_CONFIG_FAILED:
		return "USB configuration failed - unplug phone, plug again";
	case AT_STATUS_REASON_ENDPOINT_FAILED:
		return "USB endpoint failed - unplug phone, plug again";
	case AT_STATUS_REASON_RNDIS_INIT_FAILED:
		return "Tethering link failed - toggle USB tethering off/on";
	case AT_STATUS_REASON_MAC_QUERY_FAILED:
		return "Could not read link address - toggle USB tethering";
	case AT_STATUS_REASON_FILTER_FAILED:
		return "Tethering link setup failed - toggle USB tethering";
	case AT_STATUS_REASON_DHCP_FAILED:
		return "DHCP failed - is mobile data/Wi-Fi on phone on? Toggle tethering";
	case AT_STATUS_REASON_TX_WEDGED:
		return "USB send stuck - unplug phone, wait, plug again";
	case AT_STATUS_REASON_CTRL_WEDGED:
		return "USB control stuck - unplug phone, wait, plug again";
	case AT_STATUS_REASON_LINK_STALE:
		return "Phone link went quiet - toggle USB tethering";
	case AT_STATUS_REASON_SAFE_MODE:
		return "Safe mode - delete anytether_guard.txt and reboot";
	case AT_STATUS_REASON_PLUGIN_DISABLED:
		return "Tether360 is disabled";
	case AT_STATUS_REASON_FORWARDING_REVERTED:
		return "Forwarding stopped (not verified) - press reconnect to retry";
	case AT_STATUS_REASON_FORWARDING_DISABLED:
		return "Forwarding disabled this boot (boot guard) - reboot to retry";
	case AT_STATUS_REASON_FORWARDING_FAILED:
		return "Forwarding failed to start - reboot to retry";
	}
	return "";
}

/* ---- derivation ---- */

void at_status_tracker_init(AtStatusTracker *tr, uint32_t boot_id)
{
	mem_zero(tr, sizeof *tr);
	tr->boot_id = boot_id;
	tr->last_error = AT_STATUS_REASON_NONE;
	tr->prev_state = AT_STATUS_NO_PHONE;
	tr->prev_reason = AT_STATUS_REASON_NONE;
}

AtStatusState at_status_derive_state(const AtStatusFacts *f,
				     AtStatusReason *reason_out)
{
	AtStatusState state;
	AtStatusReason reason = AT_STATUS_REASON_NONE;

	if (!f) {
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_PLUGIN_DISABLED;
	} else if (f->plugin_disabled) {
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_PLUGIN_DISABLED;
	} else if (f->safe_mode) {
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_SAFE_MODE;
	} else if (!f->device_present) {
		state = AT_STATUS_NO_PHONE;
	} else if (f->error != AT_STATUS_REASON_NONE) {
		/* Hard error outranks tethering-off: a config-fail
		 * park has config_done set, rndis_found clear and
		 * an error reason, and must not render as the
		 * benign "turn on tethering" state. */
		state = AT_STATUS_ERROR;
		reason = f->error;
	} else if (f->config_done && !f->rndis_found) {
		/* Claimed phone with no RNDIS interfaces: tethering
		 * is off on the phone. Toggling it re-enumerates. */
		state = AT_STATUS_TETHERING_OFF;
		reason = AT_STATUS_REASON_NO_RNDIS;
	} else if (f->tx_dead) {
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_TX_WEDGED;
	} else if (f->ctrl_dead) {
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_CTRL_WEDGED;
	} else if (f->link_ready && f->phone_fresh &&
		   f->plugin_ip && f->dhcp_state == 4) {
		state = AT_STATUS_ONLINE;
	} else if (f->link_ready && f->plugin_ip &&
		   f->dhcp_ack_seen && f->dhcp_state != 4 &&
		   f->ping_seen &&
		   f->now_ms - f->ping_last_ms <=
			   AT_STATUS_PING_FRESH_MS) {
		/* Lease renew / NAK re-DISCOVER in flight: the old
		 * lease is kept until a new ACK, and phone_fresh
		 * drops only because it requires dhcp_state == 4.
		 * Without this the panel flickers ONLINE ->
		 * CONNECTING -> ONLINE on every renew (and on a
		 * Manager reconnect, which forces one). An initial
		 * DHCP has no ACK yet, so it cannot reach here. */
		state = AT_STATUS_ONLINE;
	} else if (f->dhcp_state == 4 && f->plugin_ip &&
		   !f->phone_fresh &&
		   (f->ping_seen ||
		    (f->dhcp_ack_seen &&
		     f->now_ms - f->dhcp_ack_ms >
			     AT_STATUS_PING_FRESH_MS))) {
		/* Had a lease (and a ping, or a long-silent ACK),
		 * then the gateway went stale: tethering or phone
		 * data was switched off. A fresh ACK with no ping
		 * yet is still CONNECTING/PING_GATEWAY below. */
		state = AT_STATUS_ERROR;
		reason = AT_STATUS_REASON_LINK_STALE;
	} else {
		state = AT_STATUS_CONNECTING;
		if (!f->config_done)
			reason = AT_STATUS_REASON_USB_CONFIG;
		else if (!f->rndis_ready)
			reason = AT_STATUS_REASON_RNDIS_INIT;
		else if (f->dhcp_state != 4 || !f->plugin_ip)
			reason = AT_STATUS_REASON_DHCP;
		else if (!f->gw_mac_known)
			reason = AT_STATUS_REASON_ARP_GATEWAY;
		else
			reason = AT_STATUS_REASON_PING_GATEWAY;
	}
	if (state == AT_STATUS_ONLINE && f &&
	    f->forwarding_blocked != AT_STATUS_FWD_BLOCKED_NONE) {
		/* Phone link is verified but title forwarding is
		 * latched off this boot (guard/revert/activation
		 * failure). Rendering ONLINE here is what made
		 * Omar press turn-on into a rejection and trust a
		 * dead link after auto-revert (v8 log lines
		 * 807/809, 1189). User turn-off is not blocked
		 * and stays ONLINE. */
		state = AT_STATUS_ERROR;
		reason = f->forwarding_blocked ==
				 AT_STATUS_FWD_BLOCKED_REVERTED
			 ? AT_STATUS_REASON_FORWARDING_REVERTED
			 : f->forwarding_blocked ==
				   AT_STATUS_FWD_BLOCKED_GUARD
			 ? AT_STATUS_REASON_FORWARDING_DISABLED
			 : AT_STATUS_REASON_FORWARDING_FAILED;
	}
	if (reason_out)
		*reason_out = reason;
	return state;
}

uint32_t at_status_lease_remaining_s(bool ack_seen, uint32_t ack_ms,
				     uint32_t lease_s, uint32_t now_ms)
{
	uint32_t elapsed_s;
	if (!ack_seen || !lease_s)
		return 0;
	elapsed_s = (now_ms - ack_ms) / 1000u; /* wrap-safe */
	if (elapsed_s >= lease_s)
		return 0;
	return lease_s - elapsed_s;
}

/* Rate over the window: oldest sample still inside
 * AT_STATUS_RATE_WINDOW_MS (or the oldest kept). Bits per
 * second = delta_bytes * 8 * 1000 / elapsed_ms, computed in
 * 64-bit integer math with manual division. */
static uint32_t window_rate_bps(uint64_t delta_bytes, uint32_t elapsed_ms)
{
	uint64_t bps;
	if (!elapsed_ms || !delta_bytes)
		return 0;
	/* delta is bounded by the window at USB speeds, but cap
	 * defensively so the multiply can never overflow. */
	if (delta_bytes > ((uint64_t)1 << 50))
		delta_bytes = (uint64_t)1 << 50;
	bps = divmod64_32(delta_bytes * 8000u, elapsed_ms, NULL);
	return bps > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)bps;
}

bool at_status_build(AtStatusTracker *tr, const AtStatusFacts *f,
		     AtStatusSnapshot *out)
{
	AtStatusReason reason;
	AtStatusState state;
	bool changed;

	mem_zero(out, sizeof *out);
	state = at_status_derive_state(f, &reason);
	changed = !tr->have_prev || tr->prev_state != state ||
		  tr->prev_reason != reason;
	tr->prev_state = state;
	tr->prev_reason = reason;
	tr->have_prev = true;
	if (state == AT_STATUS_ERROR)
		tr->last_error = reason;
	else if (f->error != AT_STATUS_REASON_NONE)
		tr->last_error = f->error;

	/* Session byte accumulation: 32-bit counters wrap, and
	 * the shell resets them per session, so a session_gen
	 * change re-baselines instead of counting a huge delta.
	 * No phone: freeze totals (panel keeps last session). */
	if (f->device_present) {
		if (!tr->counters_valid ||
		    tr->session_gen != f->session_gen) {
			tr->counters_valid = true;
			tr->session_gen = f->session_gen;
			tr->last_down32 = f->down_counter32;
			tr->last_up32 = f->up_counter32;
			tr->down_total = f->down_counter32;
			tr->up_total = f->up_counter32;
			tr->sample_count = 0;
			tr->sample_head = 0;
			tr->down_bps = 0;
			tr->up_bps = 0;
		} else {
			tr->down_total += (uint32_t)(f->down_counter32 -
						     tr->last_down32);
			tr->up_total += (uint32_t)(f->up_counter32 -
						   tr->last_up32);
			tr->last_down32 = f->down_counter32;
			tr->last_up32 = f->up_counter32;
		}
		/* Drop samples older than the window, then add. */
		while (tr->sample_count) {
			uint32_t oldest = (tr->sample_head +
					   AT_STATUS_RATE_SAMPLES -
					   tr->sample_count) %
					  AT_STATUS_RATE_SAMPLES;
			if (f->now_ms - tr->samples[oldest].t_ms <=
			    AT_STATUS_RATE_WINDOW_MS)
				break;
			tr->sample_count--;
		}
		/* Sample at ~1 Hz even when the shell builds at
		 * 4 Hz (ui_poll): otherwise the 8-sample ring spans
		 * <2 s and the 5 s window never applies. */
		{
			bool take = true;
			if (tr->sample_count) {
				uint32_t newest = (tr->sample_head +
						   AT_STATUS_RATE_SAMPLES -
						   1u) %
						  AT_STATUS_RATE_SAMPLES;
				take = f->now_ms -
					       tr->samples[newest].t_ms >=
				       900u;
			}
			if (take) {
				tr->samples[tr->sample_head].t_ms =
					f->now_ms;
				tr->samples[tr->sample_head].down_total =
					tr->down_total;
				tr->samples[tr->sample_head].up_total =
					tr->up_total;
				tr->sample_head =
					(tr->sample_head + 1u) %
					AT_STATUS_RATE_SAMPLES;
				if (tr->sample_count <
				    AT_STATUS_RATE_SAMPLES)
					tr->sample_count++;
			}
		}
		if (tr->sample_count >= 2) {
			uint32_t oldest = (tr->sample_head +
					   AT_STATUS_RATE_SAMPLES -
					   tr->sample_count) %
					  AT_STATUS_RATE_SAMPLES;
			uint32_t elapsed = f->now_ms -
					   tr->samples[oldest].t_ms;
			if (elapsed >= 250u) {
				tr->down_bps = window_rate_bps(
					tr->down_total -
						tr->samples[oldest].down_total,
					elapsed);
				tr->up_bps = window_rate_bps(
					tr->up_total -
						tr->samples[oldest].up_total,
					elapsed);
			}
		} else {
			tr->down_bps = 0;
			tr->up_bps = 0;
		}
	} else {
		/* Unplugged: rates fall to zero at once, totals and
		 * the window reset for the next session. */
		tr->down_bps = 0;
		tr->up_bps = 0;
		tr->sample_count = 0;
		tr->sample_head = 0;
		tr->counters_valid = false;
	}
	tr->last_update_ms = f->now_ms;
	tr->have_update = true;
	tr->seq++;

	out->seq = tr->seq;
	out->boot_id = tr->boot_id;
	out->updated_ms = f->now_ms;
	out->state = state;
	out->reason = reason;
	out->last_error = tr->last_error;
	if (f->phone_name && f->phone_name[0]) {
		uint32_t n = str_len(f->phone_name);
		if (n >= AT_STATUS_PHONE_NAME_CAP)
			n = AT_STATUS_PHONE_NAME_CAP - 1;
		mem_copy(out->phone_name, f->phone_name, n);
		out->phone_name[n] = '\0';
	} else if (!f->device_present) {
		mem_copy(out->phone_name, "No phone", 9);
	} else if (f->vid == 0x04E8u) {
		mem_copy(out->phone_name, "Samsung phone", 14);
	} else {
		mem_copy(out->phone_name, "USB phone", 10);
	}
	out->vid = f->vid;
	out->pid = f->pid;
	mem_copy(out->mac, f->mac, 6);
	out->plugin_ip = f->plugin_ip;
	out->title_ip = f->title_ip;
	out->title_phone_ip = f->title_phone_ip;
	out->gateway = f->gateway;
	out->dns = f->dns;
	out->lease_remaining_s = at_status_lease_remaining_s(
		f->dhcp_ack_seen, f->dhcp_ack_ms, f->dhcp_lease_s,
		f->now_ms);
	out->ping_gw_ms = f->ping_gw_ms;
	out->ping_internet_ms = f->ping_internet_ms;
	out->down_bytes = tr->down_total;
	out->up_bytes = tr->up_total;
	out->session_bytes = tr->down_total + tr->up_total;
	out->down_bps = tr->down_bps;
	out->up_bps = tr->up_bps;
	out->nat_sessions = f->nat_sessions;
	out->uptime_s = f->uptime_s;
	out->reconnects = f->reconnects;
	out->forwarding_enabled = f->forwarding_enabled;
	out->forwarding_active = f->forwarding_active;
	out->forwarding_blocked = f->forwarding_blocked;
	if (!f->device_present) {
		/* No phone: never render the previous session's
		 * addresses/lease/ping as current. Totals stay
		 * (last session), title_ip stays (console LAN
		 * identity), everything phone-side clears. */
		out->vid = 0;
		out->pid = 0;
		mem_zero(out->mac, sizeof out->mac);
		out->plugin_ip = 0;
		out->title_phone_ip = 0;
		out->gateway = 0;
		out->dns = 0;
		out->lease_remaining_s = 0;
		out->ping_gw_ms = -1;
		out->ping_internet_ms = -1;
		out->nat_sessions = 0;
		out->forwarding_active = false;
	}
	out->stage = f->stage;
	out->last_cmd_seq = f->last_cmd_seq;
	out->last_cmd = f->last_cmd;
	out->last_cmd_result = f->last_cmd_result;
	out->diag = f->diag;
	return changed;
}

bool at_status_publish_due(uint32_t last_publish_ms, bool have_published,
			   uint32_t now_ms)
{
	if (!have_published)
		return true;
	return now_ms - last_publish_ms >=
	       AT_STATUS_PUBLISH_INTERVAL_MS; /* wrap-safe */
}

bool at_status_should_publish(const AtStatusSnapshot *prev,
			      const AtStatusSnapshot *next,
			      uint32_t last_publish_ms,
			      bool have_published, uint32_t now_ms)
{
	if (!have_published || !prev)
		return true;
	if (prev->state != next->state || prev->reason != next->reason)
		return true;
	return at_status_publish_due(last_publish_ms, have_published,
				     now_ms);
}

/* ---- serialise ---- */

static void w_kv_str(Writer *w, const char *key, const char *val)
{
	w_str(w, key);
	w_char(w, '=');
	w_str(w, val);
	w_char(w, '\n');
}

static void w_kv_u32(Writer *w, const char *key, uint32_t v)
{
	w_str(w, key);
	w_char(w, '=');
	w_u32(w, v);
	w_char(w, '\n');
}

static void w_kv_u64(Writer *w, const char *key, uint64_t v)
{
	w_str(w, key);
	w_char(w, '=');
	w_u64(w, v);
	w_char(w, '\n');
}

static void w_kv_i32(Writer *w, const char *key, int32_t v)
{
	w_str(w, key);
	w_char(w, '=');
	w_i32(w, v);
	w_char(w, '\n');
}

static void w_kv_bool(Writer *w, const char *key, bool v)
{
	w_kv_u32(w, key, v ? 1u : 0u);
}

static void w_kv_ip(Writer *w, const char *key, uint32_t ip)
{
	w_str(w, key);
	w_char(w, '=');
	w_ip(w, ip);
	w_char(w, '\n');
}

/* Phone name is free text: keep it on one line, printable. */
static void w_kv_name(Writer *w, const char *key, const char *name)
{
	uint32_t i;
	w_str(w, key);
	w_char(w, '=');
	for (i = 0; name[i] && i < AT_STATUS_PHONE_NAME_CAP - 1; i++) {
		char c = name[i];
		if (c < 0x20 || c > 0x7E || c == '=')
			c = ' ';
		w_char(w, c);
	}
	w_char(w, '\n');
}

uint32_t at_status_serialize(const AtStatusSnapshot *s, char *buf,
			     uint32_t cap)
{
	Writer w;
	w.buf = buf;
	w.cap = cap;
	w.len = 0;
	w_kv_u32(&w, "anytether_status", AT_STATUS_FORMAT_VERSION);
	w_kv_u32(&w, "seq", s->seq);
	w_kv_u32(&w, "boot_id", s->boot_id);
	w_kv_u32(&w, "updated_ms", s->updated_ms);
	w_kv_str(&w, "state", at_status_state_name(s->state));
	w_kv_str(&w, "reason", at_status_reason_name(s->reason));
	w_kv_str(&w, "last_error", at_status_reason_name(s->last_error));
	w_kv_name(&w, "phone_name", s->phone_name);
	w_str(&w, "vid=");
	w_hex16(&w, s->vid);
	w_char(&w, '\n');
	w_str(&w, "pid=");
	w_hex16(&w, s->pid);
	w_char(&w, '\n');
	w_str(&w, "mac=");
	w_mac(&w, s->mac);
	w_char(&w, '\n');
	w_kv_ip(&w, "plugin_ip", s->plugin_ip);
	w_kv_ip(&w, "title_ip", s->title_ip);
	w_kv_ip(&w, "title_phone_ip", s->title_phone_ip);
	w_kv_ip(&w, "gateway", s->gateway);
	w_kv_ip(&w, "dns", s->dns);
	w_kv_u32(&w, "lease_remaining_s", s->lease_remaining_s);
	w_kv_i32(&w, "ping_gw_ms", s->ping_gw_ms);
	w_kv_i32(&w, "ping_internet_ms", s->ping_internet_ms);
	w_kv_u64(&w, "down_bytes", s->down_bytes);
	w_kv_u64(&w, "up_bytes", s->up_bytes);
	w_kv_u64(&w, "session_bytes", s->session_bytes);
	w_kv_u32(&w, "down_bps", s->down_bps);
	w_kv_u32(&w, "up_bps", s->up_bps);
	w_kv_u32(&w, "nat_sessions", s->nat_sessions);
	w_kv_u32(&w, "uptime_s", s->uptime_s);
	w_kv_u32(&w, "reconnects", s->reconnects);
	w_kv_bool(&w, "forwarding_enabled", s->forwarding_enabled);
	w_kv_bool(&w, "forwarding_active", s->forwarding_active);
	w_kv_u32(&w, "fwd_blocked",
		 (uint32_t)s->forwarding_blocked <=
				 AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED
			 ? (uint32_t)s->forwarding_blocked
			 : AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED);
	w_kv_u32(&w, "stage", s->stage);
	w_kv_u32(&w, "last_cmd_seq", s->last_cmd_seq);
	w_kv_str(&w, "last_cmd", at_status_cmd_name(s->last_cmd));
	w_kv_str(&w, "last_cmd_result",
		 at_status_cmd_result_name(s->last_cmd_result));
	w_kv_u32(&w, "diag_rx_frames", s->diag.rx_frames);
	w_kv_u32(&w, "diag_tx_frames", s->diag.tx_frames);
	w_kv_u32(&w, "diag_tx_dropped", s->diag.tx_dropped);
	w_kv_u32(&w, "diag_nat_forwarded", s->diag.nat_forwarded);
	w_kv_u32(&w, "diag_nat_delivered", s->diag.nat_delivered);
	w_kv_u32(&w, "diag_nat_no_mapping", s->diag.nat_no_mapping);
	w_kv_bool(&w, "diag_verified_inbound", s->diag.verified_inbound);
	w_kv_u32(&w, "diag_publish_count", s->diag.publish_count);
	w_kv_u32(&w, "diag_publish_fail", s->diag.publish_fail);
	w_kv_u32(&w, "diag_publish_rename_fail",
		 s->diag.publish_rename_fail);
	w_kv_u32(&w, "diag_publish_fallback", s->diag.publish_fallback);
	w_kv_u32(&w, "diag_publish_gap_max_ms",
		 s->diag.publish_gap_max_ms);
	w_kv_u32(&w, "diag_publish_write_max_ms",
		 s->diag.publish_write_max_ms);
	w_kv_u32(&w, "end", 1u);
	if (w.len + 1 > cap)
		return 0; /* never publish a truncated snapshot */
	return w_finish(&w);
}

uint32_t at_status_cmd_serialize(const AtStatusCommandRequest *req,
				 char *buf, uint32_t cap)
{
	Writer w;
	if (!req || req->cmd == AT_STATUS_CMD_NONE)
		return 0;
	w.buf = buf;
	w.cap = cap;
	w.len = 0;
	w_kv_u32(&w, "anytether_cmd", AT_STATUS_CMD_FORMAT_VERSION);
	w_kv_u32(&w, "seq", req->seq);
	w_kv_u32(&w, "boot_id", req->boot_id);
	w_kv_str(&w, "cmd", at_status_cmd_name(req->cmd));
	w_kv_u32(&w, "based_on_ms", req->based_on_ms);
	w_kv_u32(&w, "end", 1u);
	if (w.len + 1 > cap)
		return 0;
	return w_finish(&w);
}

bool at_status_cmd_is_new(const AtStatusCommandRequest *req,
			  uint32_t boot_id, uint32_t last_cmd_seq)
{
	if (!req || req->cmd == AT_STATUS_CMD_NONE)
		return false;
	if (req->boot_id != boot_id)
		return false;
	/* Serial-number comparison: newer, wrap-safe. */
	return (int32_t)(req->seq - last_cmd_seq) > 0;
}

bool at_status_cmd_is_fresh(const AtStatusCommandRequest *req,
			    uint32_t now_ms)
{
	int32_t age;
	if (!req)
		return false;
	if (!req->based_on_ms)
		return true; /* old sender: no expiry information */
	age = (int32_t)(now_ms - req->based_on_ms);
	return age >= 0 && (uint32_t)age <= AT_STATUS_CMD_MAX_AGE_MS;
}

/* ---- parse ---- */

static bool parse_u64_n(const char *s, uint32_t len, uint64_t *out)
{
	uint64_t v = 0;
	uint32_t i;
	if (!len)
		return false;
	for (i = 0; i < len; i++) {
		uint32_t d;
		if (s[i] < '0' || s[i] > '9')
			return false;
		d = (uint32_t)(s[i] - '0');
		if (v > (0xFFFFFFFFFFFFFFFFull - d) / 10u)
			return false; /* overflow */
		v = v * 10u + d;
	}
	*out = v;
	return true;
}

static bool parse_u32_n(const char *s, uint32_t len, uint32_t *out)
{
	uint64_t v;
	if (!parse_u64_n(s, len, &v) || v > 0xFFFFFFFFu)
		return false;
	*out = (uint32_t)v;
	return true;
}

static bool parse_i32_n(const char *s, uint32_t len, int32_t *out)
{
	uint64_t v;
	if (len && s[0] == '-') {
		if (!parse_u64_n(s + 1, len - 1, &v) ||
		    v > 0x80000000ull)
			return false;
		*out = v == 0x80000000ull ? (int32_t)(-2147483647 - 1)
					  : -(int32_t)v;
		return true;
	}
	if (!parse_u64_n(s, len, &v) || v > 0x7FFFFFFFu)
		return false;
	*out = (int32_t)v;
	return true;
}

static bool parse_bool_n(const char *s, uint32_t len, bool *out)
{
	if (len == 1 && s[0] == '0') {
		*out = false;
		return true;
	}
	if (len == 1 && s[0] == '1') {
		*out = true;
		return true;
	}
	return false;
}

static bool hex_val(char c, uint32_t *out)
{
	if (c >= '0' && c <= '9')
		*out = (uint32_t)(c - '0');
	else if (c >= 'a' && c <= 'f')
		*out = (uint32_t)(c - 'a' + 10);
	else if (c >= 'A' && c <= 'F')
		*out = (uint32_t)(c - 'A' + 10);
	else
		return false;
	return true;
}

static bool parse_hex16_n(const char *s, uint32_t len, uint16_t *out)
{
	uint32_t v = 0;
	uint32_t i;
	if (!len || len > 4)
		return false;
	for (i = 0; i < len; i++) {
		uint32_t d;
		if (!hex_val(s[i], &d))
			return false;
		v = (v << 4) | d;
	}
	*out = (uint16_t)v;
	return true;
}

static bool parse_ip_n(const char *s, uint32_t len, uint32_t *out)
{
	uint32_t ip = 0;
	uint32_t part = 0;
	uint32_t digits = 0;
	uint32_t parts = 0;
	uint32_t i;
	for (i = 0; i <= len; i++) {
		if (i == len || s[i] == '.') {
			if (!digits || part > 255u)
				return false;
			ip = (ip << 8) | part;
			parts++;
			part = 0;
			digits = 0;
			if (i == len)
				break;
		} else if (s[i] >= '0' && s[i] <= '9') {
			part = part * 10u + (uint32_t)(s[i] - '0');
			if (++digits > 3 || part > 255u)
				return false;
		} else {
			return false;
		}
	}
	if (parts != 4)
		return false;
	*out = ip;
	return true;
}

static bool parse_mac_n(const char *s, uint32_t len, uint8_t mac[6])
{
	uint32_t i;
	if (len != 17)
		return false;
	for (i = 0; i < 6; i++) {
		uint32_t hi, lo;
		if (!hex_val(s[i * 3], &hi) ||
		    !hex_val(s[i * 3 + 1], &lo))
			return false;
		if (i < 5 && s[i * 3 + 2] != ':')
			return false;
		mac[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

static bool state_from_name(const char *s, uint32_t len,
			    AtStatusState *out)
{
	uint32_t i;
	for (i = 0; i < sizeof state_names / sizeof state_names[0]; i++)
		if (str_eq_n(s, len, state_names[i])) {
			*out = (AtStatusState)i;
			return true;
		}
	return false;
}

static bool reason_from_name(const char *s, uint32_t len,
			     AtStatusReason *out)
{
	uint32_t i;
	for (i = 0; i < sizeof reason_names / sizeof reason_names[0];
	     i++)
		if (str_eq_n(s, len, reason_names[i])) {
			*out = (AtStatusReason)i;
			return true;
		}
	return false;
}

static bool cmd_from_name(const char *s, uint32_t len,
			  AtStatusCommand *out)
{
	uint32_t i;
	for (i = 1; i < sizeof cmd_names / sizeof cmd_names[0]; i++)
		if (str_eq_n(s, len, cmd_names[i])) {
			*out = (AtStatusCommand)i;
			return true;
		}
	return false;
}

static bool cmd_result_from_name(const char *s, uint32_t len,
				 AtStatusCommandResult *out)
{
	uint32_t i;
	for (i = 0;
	     i < sizeof cmd_result_names / sizeof cmd_result_names[0];
	     i++)
		if (str_eq_n(s, len, cmd_result_names[i])) {
			*out = (AtStatusCommandResult)i;
			return true;
		}
	return false;
}

/* Iterate key=value lines. cb returns false to abort (parse
 * error). Blank lines are skipped; a line without '=' is an
 * error. */
typedef bool (*LineCb)(void *ctx, const char *key, uint32_t key_len,
		       const char *val, uint32_t val_len);

static bool parse_lines(const char *buf, uint32_t len, LineCb cb,
			void *ctx)
{
	uint32_t pos = 0;
	if (!buf || !len)
		return false;
	while (pos < len) {
		uint32_t start = pos;
		uint32_t eq = 0;
		uint32_t end;
		bool have_eq = false;
		while (pos < len && buf[pos] != '\n')
			pos++;
		end = pos;
		if (pos < len)
			pos++; /* skip newline */
		if (end > start && buf[end - 1] == '\r')
			end--;
		if (end == start)
			continue; /* blank line */
		{
			uint32_t i;
			for (i = start; i < end; i++)
				if (buf[i] == '=') {
					eq = i;
					have_eq = true;
					break;
				}
		}
		if (!have_eq || eq == start)
			return false;
		if (!cb(ctx, buf + start, eq - start, buf + eq + 1,
			end - eq - 1))
			return false;
	}
	return true;
}

typedef struct {
	AtStatusSnapshot snap;
	bool have_version, have_seq, have_boot, have_state, have_end;
} ParseCtx;

#define KEY_IS(k) str_eq_n(key, key_len, k)

static bool status_line(void *vctx, const char *key, uint32_t key_len,
			const char *val, uint32_t val_len)
{
	ParseCtx *c = (ParseCtx *)vctx;
	AtStatusSnapshot *s = &c->snap;
	uint32_t u32;
	uint64_t u64;

	/* end=1 must be the last line: anything after it is a
	 * torn overwrite's old tail (EOF-set failure) whose
	 * duplicate keys would silently overwrite the new
	 * snapshot's values. Reject; caller keeps last good. */
	if (c->have_end)
		return false;

	if (KEY_IS("anytether_status")) {
		if (!parse_u32_n(val, val_len, &u32) ||
		    u32 != AT_STATUS_FORMAT_VERSION)
			return false;
		c->have_version = true;
	} else if (KEY_IS("seq")) {
		if (!parse_u32_n(val, val_len, &s->seq))
			return false;
		c->have_seq = true;
	} else if (KEY_IS("boot_id")) {
		if (!parse_u32_n(val, val_len, &s->boot_id))
			return false;
		c->have_boot = true;
	} else if (KEY_IS("updated_ms")) {
		if (!parse_u32_n(val, val_len, &s->updated_ms))
			return false;
	} else if (KEY_IS("state")) {
		if (!state_from_name(val, val_len, &s->state))
			return false;
		c->have_state = true;
	} else if (KEY_IS("reason")) {
		if (!reason_from_name(val, val_len, &s->reason))
			return false;
	} else if (KEY_IS("last_error")) {
		if (!reason_from_name(val, val_len, &s->last_error))
			return false;
	} else if (KEY_IS("phone_name")) {
		uint32_t n = val_len;
		uint32_t i;
		if (n >= AT_STATUS_PHONE_NAME_CAP)
			n = AT_STATUS_PHONE_NAME_CAP - 1;
		for (i = 0; i < n; i++) {
			char ch = val[i];
			s->phone_name[i] =
				(ch < 0x20 || ch > 0x7E) ? ' ' : ch;
		}
		s->phone_name[n] = '\0';
	} else if (KEY_IS("vid")) {
		if (!parse_hex16_n(val, val_len, &s->vid))
			return false;
	} else if (KEY_IS("pid")) {
		if (!parse_hex16_n(val, val_len, &s->pid))
			return false;
	} else if (KEY_IS("mac")) {
		if (!parse_mac_n(val, val_len, s->mac))
			return false;
	} else if (KEY_IS("plugin_ip")) {
		if (!parse_ip_n(val, val_len, &s->plugin_ip))
			return false;
	} else if (KEY_IS("title_ip")) {
		if (!parse_ip_n(val, val_len, &s->title_ip))
			return false;
	} else if (KEY_IS("title_phone_ip")) {
		if (!parse_ip_n(val, val_len, &s->title_phone_ip))
			return false;
	} else if (KEY_IS("gateway")) {
		if (!parse_ip_n(val, val_len, &s->gateway))
			return false;
	} else if (KEY_IS("dns")) {
		if (!parse_ip_n(val, val_len, &s->dns))
			return false;
	} else if (KEY_IS("lease_remaining_s")) {
		if (!parse_u32_n(val, val_len, &s->lease_remaining_s))
			return false;
	} else if (KEY_IS("ping_gw_ms")) {
		if (!parse_i32_n(val, val_len, &s->ping_gw_ms))
			return false;
	} else if (KEY_IS("ping_internet_ms")) {
		if (!parse_i32_n(val, val_len, &s->ping_internet_ms))
			return false;
	} else if (KEY_IS("down_bytes")) {
		if (!parse_u64_n(val, val_len, &u64))
			return false;
		s->down_bytes = u64;
	} else if (KEY_IS("up_bytes")) {
		if (!parse_u64_n(val, val_len, &u64))
			return false;
		s->up_bytes = u64;
	} else if (KEY_IS("session_bytes")) {
		if (!parse_u64_n(val, val_len, &u64))
			return false;
		s->session_bytes = u64;
	} else if (KEY_IS("down_bps")) {
		if (!parse_u32_n(val, val_len, &s->down_bps))
			return false;
	} else if (KEY_IS("up_bps")) {
		if (!parse_u32_n(val, val_len, &s->up_bps))
			return false;
	} else if (KEY_IS("nat_sessions")) {
		if (!parse_u32_n(val, val_len, &s->nat_sessions))
			return false;
	} else if (KEY_IS("uptime_s")) {
		if (!parse_u32_n(val, val_len, &s->uptime_s))
			return false;
	} else if (KEY_IS("reconnects")) {
		if (!parse_u32_n(val, val_len, &s->reconnects))
			return false;
	} else if (KEY_IS("forwarding_enabled")) {
		if (!parse_bool_n(val, val_len, &s->forwarding_enabled))
			return false;
	} else if (KEY_IS("forwarding_active")) {
		if (!parse_bool_n(val, val_len, &s->forwarding_active))
			return false;
	} else if (KEY_IS("fwd_blocked")) {
		if (!parse_u32_n(val, val_len, &u32) ||
		    u32 > AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED)
			return false;
		s->forwarding_blocked = (AtStatusForwardingBlocked)u32;
	} else if (KEY_IS("stage")) {
		if (!parse_u32_n(val, val_len, &s->stage))
			return false;
	} else if (KEY_IS("last_cmd_seq")) {
		if (!parse_u32_n(val, val_len, &s->last_cmd_seq))
			return false;
	} else if (KEY_IS("last_cmd")) {
		if (str_eq_n(val, val_len, "none"))
			s->last_cmd = AT_STATUS_CMD_NONE;
		else if (!cmd_from_name(val, val_len, &s->last_cmd))
			return false;
	} else if (KEY_IS("last_cmd_result")) {
		if (!cmd_result_from_name(val, val_len,
					  &s->last_cmd_result))
			return false;
	} else if (KEY_IS("diag_rx_frames")) {
		if (!parse_u32_n(val, val_len, &s->diag.rx_frames))
			return false;
	} else if (KEY_IS("diag_tx_frames")) {
		if (!parse_u32_n(val, val_len, &s->diag.tx_frames))
			return false;
	} else if (KEY_IS("diag_tx_dropped")) {
		if (!parse_u32_n(val, val_len, &s->diag.tx_dropped))
			return false;
	} else if (KEY_IS("diag_nat_forwarded")) {
		if (!parse_u32_n(val, val_len, &s->diag.nat_forwarded))
			return false;
	} else if (KEY_IS("diag_nat_delivered")) {
		if (!parse_u32_n(val, val_len, &s->diag.nat_delivered))
			return false;
	} else if (KEY_IS("diag_nat_no_mapping")) {
		if (!parse_u32_n(val, val_len, &s->diag.nat_no_mapping))
			return false;
	} else if (KEY_IS("diag_verified_inbound")) {
		if (!parse_bool_n(val, val_len,
				  &s->diag.verified_inbound))
			return false;
	} else if (KEY_IS("diag_publish_count")) {
		if (!parse_u32_n(val, val_len, &s->diag.publish_count))
			return false;
	} else if (KEY_IS("diag_publish_fail")) {
		if (!parse_u32_n(val, val_len, &s->diag.publish_fail))
			return false;
	} else if (KEY_IS("diag_publish_rename_fail")) {
		if (!parse_u32_n(val, val_len,
				 &s->diag.publish_rename_fail))
			return false;
	} else if (KEY_IS("diag_publish_fallback")) {
		if (!parse_u32_n(val, val_len, &s->diag.publish_fallback))
			return false;
	} else if (KEY_IS("diag_publish_gap_max_ms")) {
		if (!parse_u32_n(val, val_len,
				 &s->diag.publish_gap_max_ms))
			return false;
	} else if (KEY_IS("diag_publish_write_max_ms")) {
		if (!parse_u32_n(val, val_len,
				 &s->diag.publish_write_max_ms))
			return false;
	} else if (KEY_IS("end")) {
		if (!parse_u32_n(val, val_len, &u32) || u32 != 1u)
			return false;
		c->have_end = true;
	}
	/* Unknown keys: ignored for forward compatibility. */
	return true;
}

bool at_status_parse(const char *buf, uint32_t len,
		     AtStatusSnapshot *out)
{
	ParseCtx c;
	if (!out)
		return false;
	mem_zero(&c, sizeof c);
	c.snap.ping_gw_ms = -1;
	c.snap.ping_internet_ms = -1;
	if (!parse_lines(buf, len, status_line, &c))
		return false;
	if (!c.have_version || !c.have_seq || !c.have_boot ||
	    !c.have_state || !c.have_end)
		return false;
	*out = c.snap;
	return true;
}

typedef struct {
	AtStatusCommandRequest req;
	bool have_version, have_seq, have_boot, have_cmd, have_end;
} CmdParseCtx;

static bool cmd_line(void *vctx, const char *key, uint32_t key_len,
		     const char *val, uint32_t val_len)
{
	CmdParseCtx *c = (CmdParseCtx *)vctx;
	uint32_t u32;
	if (c->have_end)
		return false; /* torn tail after end=1: see status */
	if (KEY_IS("anytether_cmd")) {
		if (!parse_u32_n(val, val_len, &u32) ||
		    u32 != AT_STATUS_CMD_FORMAT_VERSION)
			return false;
		c->have_version = true;
	} else if (KEY_IS("seq")) {
		if (!parse_u32_n(val, val_len, &c->req.seq))
			return false;
		c->have_seq = true;
	} else if (KEY_IS("boot_id")) {
		if (!parse_u32_n(val, val_len, &c->req.boot_id))
			return false;
		c->have_boot = true;
	} else if (KEY_IS("cmd")) {
		if (!cmd_from_name(val, val_len, &c->req.cmd))
			return false;
		c->have_cmd = true;
	} else if (KEY_IS("based_on_ms")) {
		if (!parse_u32_n(val, val_len, &c->req.based_on_ms))
			return false;
	} else if (KEY_IS("end")) {
		if (!parse_u32_n(val, val_len, &u32) || u32 != 1u)
			return false;
		c->have_end = true;
	}
	return true;
}

bool at_status_cmd_parse(const char *buf, uint32_t len,
			 AtStatusCommandRequest *out)
{
	CmdParseCtx c;
	if (!out)
		return false;
	mem_zero(&c, sizeof c);
	if (!parse_lines(buf, len, cmd_line, &c))
		return false;
	if (!c.have_version || !c.have_seq || !c.have_boot ||
	    !c.have_cmd || !c.have_end)
		return false;
	*out = c.req;
	return true;
}

/* ---- UI formatting ---- */

static Writer writer_for(char *buf, uint32_t cap)
{
	Writer w;
	w.buf = buf;
	w.cap = cap;
	w.len = 0;
	return w;
}

uint32_t at_status_format_ip(uint32_t ip, char *buf, uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	if (!ip)
		w_str(&w, "--");
	else
		w_ip(&w, ip);
	return w_finish(&w);
}

uint32_t at_status_format_mac(const uint8_t mac[6], char *buf,
			      uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	w_mac(&w, mac);
	return w_finish(&w);
}

uint32_t at_status_format_rate_bps(uint32_t bps, char *buf,
				   uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	if (bps < 1000u) {
		w_u32(&w, bps);
		w_str(&w, " b/s");
	} else if (bps < 1000000u) {
		w_scaled1(&w, bps, 1000u);
		w_str(&w, " Kb/s");
	} else if (bps < 1000000000u) {
		w_scaled1(&w, bps, 1000000u);
		w_str(&w, " Mb/s");
	} else {
		w_scaled1(&w, bps, 1000000000u);
		w_str(&w, " Gb/s");
	}
	return w_finish(&w);
}

uint32_t at_status_format_bytes(uint64_t bytes, char *buf,
				uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	if (bytes < 1000u) {
		w_u64(&w, bytes);
		w_str(&w, " B");
	} else if (bytes < 1000000u) {
		w_scaled1(&w, bytes, 1000u);
		w_str(&w, " KB");
	} else if (bytes < 1000000000u) {
		w_scaled1(&w, bytes, 1000000u);
		w_str(&w, " MB");
	} else if (bytes < 1000000000000ull) {
		w_scaled1(&w, bytes, 1000000000u);
		w_str(&w, " GB");
	} else {
		w_scaled1(&w, divmod64_32(bytes, 1000u, NULL),
			  1000000000u);
		w_str(&w, " TB");
	}
	return w_finish(&w);
}

uint32_t at_status_format_duration_s(uint32_t seconds, char *buf,
				     uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	if (seconds < 60u) {
		w_u32(&w, seconds);
		w_char(&w, 's');
	} else if (seconds < 3600u) {
		uint32_t s = seconds % 60u;
		w_u32(&w, seconds / 60u);
		w_str(&w, "m ");
		if (s < 10u)
			w_char(&w, '0');
		w_u32(&w, s);
		w_char(&w, 's');
	} else if (seconds < 86400u) {
		w_u32(&w, seconds / 3600u);
		w_str(&w, "h ");
		w_u32(&w, (seconds % 3600u) / 60u);
		w_char(&w, 'm');
	} else {
		w_u32(&w, seconds / 86400u);
		w_str(&w, "d ");
		w_u32(&w, (seconds % 86400u) / 3600u);
		w_char(&w, 'h');
	}
	return w_finish(&w);
}

uint32_t at_status_format_ping_ms(int32_t ms, char *buf, uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	if (ms < 0)
		w_str(&w, "--");
	else {
		w_i32(&w, ms);
		w_str(&w, " ms");
	}
	return w_finish(&w);
}

uint32_t at_status_format_guide_line(const AtStatusSnapshot *s,
				     char *buf, uint32_t cap)
{
	Writer w = writer_for(buf, cap);
	char rate[24];
	if (!s) {
		w_str(&w, "No status - plugin not publishing");
		return w_finish(&w);
	}
	switch (s->state) {
	case AT_STATUS_NO_PHONE:
		w_str(&w, "No phone - plug in USB, enable tethering");
		break;
	case AT_STATUS_TETHERING_OFF:
		w_str(&w, "Phone connected - tethering off");
		break;
	case AT_STATUS_CONNECTING:
		w_str(&w, "Connecting - ");
		switch (s->reason) {
		case AT_STATUS_REASON_USB_CONFIG:
			w_str(&w, "reading USB...");
			break;
		case AT_STATUS_REASON_RNDIS_INIT:
			w_str(&w, "starting link...");
			break;
		case AT_STATUS_REASON_DHCP:
			w_str(&w, "getting IP address...");
			break;
		case AT_STATUS_REASON_ARP_GATEWAY:
			w_str(&w, "finding gateway...");
			break;
		default:
			w_str(&w, "checking gateway...");
			break;
		}
		break;
	case AT_STATUS_ONLINE:
		w_str(&w, "Online - ");
		at_status_format_rate_bps(s->down_bps, rate,
					  sizeof rate);
		w_str(&w, rate);
		w_str(&w, " down, ");
		at_status_format_rate_bps(s->up_bps, rate, sizeof rate);
		w_str(&w, rate);
		w_str(&w, " up");
		if (!s->forwarding_enabled)
			w_str(&w, " (forwarding off)");
		break;
	case AT_STATUS_ERROR:
		w_str(&w, "Error - ");
		switch (s->reason) {
		case AT_STATUS_REASON_DHCP_FAILED:
			w_str(&w, "DHCP failed, toggle tethering");
			break;
		case AT_STATUS_REASON_TX_WEDGED:
		case AT_STATUS_REASON_CTRL_WEDGED:
			w_str(&w, "USB stuck, replug phone");
			break;
		case AT_STATUS_REASON_LINK_STALE:
			w_str(&w, "link quiet, toggle tethering");
			break;
		case AT_STATUS_REASON_SAFE_MODE:
			w_str(&w, "safe mode, see Manager");
			break;
		case AT_STATUS_REASON_PLUGIN_DISABLED:
			w_str(&w, "disabled");
			break;
		case AT_STATUS_REASON_FORWARDING_REVERTED:
			w_str(&w, "forwarding stopped, reconnect to retry");
			break;
		case AT_STATUS_REASON_FORWARDING_DISABLED:
		case AT_STATUS_REASON_FORWARDING_FAILED:
			w_str(&w, "forwarding off this boot, reboot");
			break;
		default:
			w_str(&w, "toggle USB tethering");
			break;
		}
		break;
	}
	return w_finish(&w);
}
