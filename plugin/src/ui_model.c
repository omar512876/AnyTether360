// SPDX-License-Identifier: GPL-3.0-or-later
// See ui_model.h. Pure formatting/mapping only.
#include "ui_model.h"

/* ---- tiny string builder (no printf, truncation-safe) ---- */
typedef struct {
	char *buf;
	uint32_t cap;
	uint32_t len;
} Bld;

static void b_init(Bld *b, char *buf, uint32_t cap)
{
	b->buf = buf;
	b->cap = cap;
	b->len = 0;
	if (cap)
		buf[0] = '\0';
}

static void b_ch(Bld *b, char c)
{
	if (b->len + 1 < b->cap) {
		b->buf[b->len++] = c;
		b->buf[b->len] = '\0';
	}
}

static void b_str(Bld *b, const char *s)
{
	if (!s)
		return;
	while (*s)
		b_ch(b, *s++);
}

static void b_u32(Bld *b, uint32_t v)
{
	char tmp[10];
	uint32_t n = 0;
	if (!v) {
		b_ch(b, '0');
		return;
	}
	while (v) {
		tmp[n++] = (char)('0' + (v % 10u));
		v /= 10u;
	}
	while (n)
		b_ch(b, tmp[--n]);
}

static void b_hex(Bld *b, uint32_t v, uint32_t digits)
{
	static const char hex[] = "0123456789abcdef";
	uint32_t i;
	for (i = digits; i-- > 0;)
		b_ch(b, hex[(v >> (i * 4u)) & 0xFu]);
}

static void copy_str(char *dst, uint32_t cap, const char *src)
{
	Bld b;
	b_init(&b, dst, cap);
	b_str(&b, src);
}

/* Lowercase ASCII copy (Metro titles/labels are lowercase;
 * phone names keep their case, so only fixed strings and
 * reason labels pass through here). */
static void copy_lower(char *dst, uint32_t cap, const char *src)
{
	Bld b;
	b_init(&b, dst, cap);
	if (!src)
		return;
	while (*src) {
		char c = *src++;
		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		b_ch(&b, c);
	}
}

static void fmt_ip_or_dash(uint32_t ip, char *buf, uint32_t cap)
{
	if (ip)
		at_status_format_ip(ip, buf, cap);
	else
		copy_str(buf, cap, "--");
}

/* ---- freshness ---- */

void at_ui_freshness_init(AtUiFreshness *f)
{
	f->have = false;
	f->boot_id = 0;
	f->seq = 0;
	f->last_advance_ms = 0;
	f->prev_boot_count = 0;
	f->awaiting_advance = true;
	f->first_seen_ms = 0;
	f->no_advance_polls = 0;
	f->stale_latched = false;
	f->seq_advances = 0;
	f->stale_enters = 0;
}

uint32_t at_ui_freshness_age_ms(const AtUiFreshness *f,
				uint32_t now_ms)
{
	if (!f->have)
		return 0;
	if (f->awaiting_advance)
		return now_ms - f->first_seen_ms;
	return now_ms - f->last_advance_ms;
}

AtUiFreshnessView at_ui_freshness_view(const AtUiFreshness *f,
				       uint32_t now_ms)
{
	uint32_t age;
	if (!f->have || f->awaiting_advance || f->stale_latched)
		return AT_UI_VIEW_STALE;
	age = now_ms - f->last_advance_ms;
	if (age > AT_UI_STALE_MS &&
	    f->no_advance_polls >= AT_UI_STALE_MIN_POLLS)
		return AT_UI_VIEW_STALE;
	if (age > AT_UI_SUSPECT_MS)
		return AT_UI_VIEW_SUSPECT;
	return AT_UI_VIEW_FRESH;
}

bool at_ui_freshness_stale(const AtUiFreshness *f, uint32_t now_ms)
{
	return at_ui_freshness_view(f, now_ms) == AT_UI_VIEW_STALE;
}

bool at_ui_freshness_command_ok(const AtUiFreshness *f,
				uint32_t now_ms)
{
	if (!f->have || f->awaiting_advance)
		return false;
	return (uint32_t)(now_ms - f->last_advance_ms) <=
	       AT_UI_SUSPECT_MS;
}

/* Count one no-advance poll and latch STALE when the
 * hysteresis conditions are met. Latching (not the view
 * derivation) is what stale_enters counts, so a 9 s freeze
 * enters STALE exactly once however long it lasts. */
static AtUiFreshnessView freshness_no_advance(AtUiFreshness *f,
					      uint32_t now_ms)
{
	if (f->have) {
		f->no_advance_polls++;
		if (!f->awaiting_advance && !f->stale_latched &&
		    (uint32_t)(now_ms - f->last_advance_ms) >
			    AT_UI_STALE_MS &&
		    f->no_advance_polls >= AT_UI_STALE_MIN_POLLS) {
			f->stale_latched = true;
			f->stale_enters++;
		}
	}
	return at_ui_freshness_view(f, now_ms);
}

AtUiFreshnessView at_ui_freshness_poll(AtUiFreshness *f,
				       uint32_t now_ms)
{
	return freshness_no_advance(f, now_ms);
}

bool at_ui_freshness_accepts(const AtUiFreshness *f,
			     const AtStatusSnapshot *snap)
{
	uint32_t i;
	if (!snap)
		return false;
	if (!f->have || snap->boot_id == f->boot_id)
		return true;
	for (i = 0; i < f->prev_boot_count && i < 4u; i++)
		if (snap->boot_id == f->prev_boot_id[i])
			return false;
	return true;
}

int32_t at_ui_pick_status(const AtUiStatusCandidate *cands,
			  uint32_t count, const AtUiFreshness *fresh)
{
	int32_t best = -1;
	uint32_t i;
	if (!cands || !fresh)
		return -1;
	for (i = 0; i < count; i++) {
		const AtUiStatusCandidate *c = &cands[i];
		const AtUiStatusCandidate *b;
		uint32_t j;
		bool prev_boot = false;
		for (j = 0; j < fresh->prev_boot_count && j < 4u; j++)
			if (c->boot_id == fresh->prev_boot_id[j])
				prev_boot = true;
		if (prev_boot)
			continue;
		if (best < 0) {
			best = (int32_t)i;
			continue;
		}
		b = &cands[best];
		if (c->boot_id == b->boot_id) {
			if ((int32_t)(c->seq - b->seq) > 0)
				best = (int32_t)i;
			continue;
		}
		/* Different boots: advancing beats frozen; if
		 * both or neither advance, current boot wins;
		 * otherwise earliest path stands. */
		if (c->advancing && !b->advancing) {
			best = (int32_t)i;
			continue;
		}
		if (b->advancing && !c->advancing)
			continue;
		if (fresh->have && c->boot_id == fresh->boot_id &&
		    b->boot_id != fresh->boot_id)
			best = (int32_t)i;
	}
	return best;
}

bool at_ui_freshness_update(AtUiFreshness *f,
			    const AtStatusSnapshot *snap,
			    uint32_t now_ms)
{
	if (!snap)
		return freshness_no_advance(f, now_ms) ==
		       AT_UI_VIEW_STALE;
	if (!f->have || snap->boot_id != f->boot_id) {
		if (!at_ui_freshness_accepts(f, snap))
			return freshness_no_advance(f, now_ms) ==
			       AT_UI_VIEW_STALE;
		if (f->have) {
			uint32_t i;
			/* Ring of the last 4 boots, newest last. */
			if (f->prev_boot_count == 4u) {
				for (i = 0; i < 3u; i++)
					f->prev_boot_id[i] =
						f->prev_boot_id[i + 1u];
				f->prev_boot_count = 3u;
			}
			f->prev_boot_id[f->prev_boot_count++] =
				f->boot_id;
		}
		f->have = true;
		f->boot_id = snap->boot_id;
		f->seq = snap->seq;
		f->awaiting_advance = true;
		f->first_seen_ms = now_ms;
		f->no_advance_polls = 0;
		f->stale_latched = false;
		return true; /* STALE until seq moves in this boot:
				a first sighting is never ONLINE */
	}
	if ((int32_t)(snap->seq - f->seq) > 0) {
		f->seq = snap->seq;
		f->last_advance_ms = now_ms;
		f->awaiting_advance = false;
		f->no_advance_polls = 0;
		f->stale_latched = false; /* advance exits STALE */
		f->seq_advances++;
		return false;
	}
	/* Same seq, or an older copy: no advance. */
	return freshness_no_advance(f, now_ms) == AT_UI_VIEW_STALE;
}

bool at_ui_status_text_torn(const char *buf, uint32_t len)
{
	static const char header[] = "anytether_status=";
	static const char sentinel[] = "\nend=1";
	uint32_t i, j;
	bool have_header = false, have_end = false;
	if (!buf || !len)
		return false;
	for (i = 0; i + sizeof header - 1 <= len && !have_header; i++) {
		for (j = 0; header[j]; j++)
			if (buf[i + j] != header[j])
				break;
		if (!header[j])
			have_header = true;
	}
	if (!have_header)
		return false;
	for (i = 0; i + sizeof sentinel - 1 <= len && !have_end; i++) {
		for (j = 0; sentinel[j]; j++)
			if (buf[i + j] != sentinel[j])
				break;
		if (!sentinel[j])
			have_end = true;
	}
	/* end=1 as the very first line is not a snapshot. */
	return !have_end;
}

/* ---- state wording ---- */

static const char *state_word(const AtStatusSnapshot *snap,
			      AtUiFreshnessView view)
{
	if (!snap)
		return "NO STATUS";
	if (view == AT_UI_VIEW_STALE)
		return "STALE";
	/* SUSPECT renders the last-good state word (ONLINE
	 * stays ONLINE); the wizard carries the delayed note. */
	switch (snap->state) {
	case AT_STATUS_ONLINE: return "ONLINE";
	case AT_STATUS_CONNECTING: return "CONNECTING";
	case AT_STATUS_NO_PHONE: return "NO PHONE";
	case AT_STATUS_TETHERING_OFF: return "TETHERING OFF";
	case AT_STATUS_ERROR: return "ERROR";
	}
	return "ERROR";
}

static void build_wizard(const AtStatusSnapshot *snap,
			 AtUiFreshnessView view, uint32_t age_ms,
			 char *buf, uint32_t cap)
{
	if (!snap) {
		copy_str(buf, cap,
			 "no status from the plugin - put anytether_ui.txt "
			 "in the plugin home folder (beside "
			 "AnyTether360.log) and reboot");
		return;
	}
	if (view == AT_UI_VIEW_STALE) {
		copy_str(buf, cap,
			 "status stopped updating - the plugin may not be "
			 "running; check AnyTether360.log or reboot");
		return;
	}
	switch (snap->state) {
	case AT_STATUS_NO_PHONE:
		copy_str(buf, cap,
			 "no phone - plug the usb cable into a front port");
		break;
	case AT_STATUS_TETHERING_OFF:
		copy_str(buf, cap,
			 "phone plugged - turn on usb tethering "
			 "(settings > connections > mobile hotspot "
			 "and tethering)");
		break;
	case AT_STATUS_CONNECTING:
	case AT_STATUS_ERROR:
		copy_lower(buf, cap,
			   at_status_reason_label(snap->reason));
		if (!buf[0])
			copy_str(buf, cap,
				 snap->state == AT_STATUS_ERROR
					 ? "something failed - see connection details"
					 : "connecting...");
		break;
	case AT_STATUS_ONLINE:
		if (!snap->forwarding_enabled)
			/* User turn-off outranks a lingering
			 * title_phone_ip from before the toggle. */
			copy_str(buf, cap,
				 "phone online - forwarding is off");
		else if (snap->forwarding_active &&
			 !snap->diag.verified_inbound &&
			 !snap->title_phone_ip)
			/* Link up but no title traffic has been
			 * verified yet (e.g. sitting in this
			 * Manager): the 120 s auto-revert can
			 * still stop forwarding. Do not promise
			 * "online through your phone" yet. */
			copy_str(buf, cap,
				 "phone online - xbox connection not verified yet");
		else if (snap->forwarding_active)
			copy_str(buf, cap, "online through your phone");
		else if (snap->title_phone_ip)
			copy_str(buf, cap,
				 "online - the xbox has its own phone address");
		else
			copy_str(buf, cap,
				 "phone online - forwarding not active yet");
		break;
	default:
		copy_str(buf, cap, "");
		break;
	}
	if (view == AT_UI_VIEW_SUSPECT) {
		Bld b;
		b.buf = buf;
		b.cap = cap;
		b.len = 0;
		while (b.len < cap && buf[b.len])
			b.len++;
		if (b.len)
			b_str(&b, " - ");
		b_str(&b, "status delayed ");
		b_u32(&b, age_ms / 1000u);
		b_str(&b, "s (commands paused)");
	}
}

/* ---- main screen ---- */

void at_ui_build_main(const AtStatusSnapshot *snap, bool stale,
		      uint32_t selected, AtUiMainScreen *out)
{
	at_ui_build_main_ex(snap,
			    stale ? AT_UI_VIEW_STALE : AT_UI_VIEW_FRESH,
			    0, selected, out);
}

void at_ui_build_main_ex(const AtStatusSnapshot *snap,
			 AtUiFreshnessView view, uint32_t age_ms,
			 uint32_t selected, AtUiMainScreen *out)
{
	char ip[16];
	Bld b;
	uint32_t i;

	if (selected >= AT_UI_MENU_COUNT)
		selected = AT_UI_MENU_COUNT - 1;
	out->selected = selected;
	copy_str(out->title, sizeof out->title, "anytether360");
	copy_str(out->state_word, sizeof out->state_word,
		 state_word(snap, view));
	out->state_is_error = snap && view != AT_UI_VIEW_STALE &&
			      snap->state == AT_STATUS_ERROR;
	build_wizard(snap, view, age_ms, out->wizard,
		     sizeof out->wizard);
	copy_str(out->footer, sizeof out->footer,
		 "A  select      B  back      Y  details");

	if (!snap) {
		copy_str(out->phone_name, sizeof out->phone_name,
			 "no phone");
		copy_str(out->phone_line2, sizeof out->phone_line2,
			 "xbox --");
		copy_str(out->phone_line3, sizeof out->phone_line3,
			 "plugin --");
		copy_str(out->phone_line4, sizeof out->phone_line4,
			 "phone gw --");
		copy_str(out->download_value,
			 sizeof out->download_value, "--");
		copy_str(out->download_sub, sizeof out->download_sub,
			 "download");
		copy_str(out->upload_value, sizeof out->upload_value,
			 "--");
		copy_str(out->upload_sub, sizeof out->upload_sub,
			 "upload - ping --");
	} else {
		copy_str(out->phone_name, sizeof out->phone_name,
			 snap->phone_name[0] ? snap->phone_name
					     : "usb phone");
		/* Labelled addresses (v8.2): title on the home
		 * LAN (ethernet in) vs title on the phone
		 * subnet (Flow B) are different facts from the
		 * plugin lease and the phone gateway; never
		 * present a LAN title IP beside a phone
		 * gateway as if they shared a subnet. */
		if (snap->title_phone_ip) {
			fmt_ip_or_dash(snap->title_phone_ip, ip,
				       sizeof ip);
			b_init(&b, out->phone_line2,
			       sizeof out->phone_line2);
			b_str(&b, "xbox phone ");
		} else {
			fmt_ip_or_dash(snap->title_ip, ip, sizeof ip);
			b_init(&b, out->phone_line2,
			       sizeof out->phone_line2);
			b_str(&b, "xbox LAN ");
		}
		b_str(&b, ip);
		fmt_ip_or_dash(snap->plugin_ip, ip, sizeof ip);
		b_init(&b, out->phone_line3, sizeof out->phone_line3);
		b_str(&b, "plugin ");
		b_str(&b, ip);
		fmt_ip_or_dash(snap->gateway, ip, sizeof ip);
		b_init(&b, out->phone_line4, sizeof out->phone_line4);
		b_str(&b, "phone gw ");
		b_str(&b, ip);

		at_status_format_rate_bps(snap->down_bps,
					  out->download_value,
					  sizeof out->download_value);
		{
			char bytes[24];
			at_status_format_bytes(snap->down_bytes, bytes,
					       sizeof bytes);
			b_init(&b, out->download_sub,
			       sizeof out->download_sub);
			b_str(&b, "download - ");
			b_str(&b, bytes);
			b_str(&b, " this session");
		}
		at_status_format_rate_bps(snap->up_bps,
					  out->upload_value,
					  sizeof out->upload_value);
		{
			char ping[24];
			at_status_format_ping_ms(snap->ping_gw_ms, ping,
						 sizeof ping);
			b_init(&b, out->upload_sub,
			       sizeof out->upload_sub);
			b_str(&b, "upload - ping ");
			b_str(&b, ping);
		}
	}

	copy_str(out->menu_label[0], sizeof out->menu_label[0],
		 "reconnect");
	copy_str(out->menu_label[1], sizeof out->menu_label[1],
		 "connection details");
	copy_str(out->menu_label[2], sizeof out->menu_label[2],
		 snap && snap->forwarding_enabled
			 ? "turn anytether off"
			 : "turn anytether on");

	for (i = 0; i < AT_UI_MENU_COUNT; i++)
		out->menu_enabled[i] = false;
	/* Details always opens (it explains a missing plugin).
	 * Reconnect needs a phone that is not mid-connect; the
	 * plugin still has the final say and can reject. */
	out->menu_enabled[1] = true;
	/* Command rows only in FRESH: SUSPECT renders
	 * last-good but the strict >3 s command gate applies. */
	if (snap && view == AT_UI_VIEW_FRESH) {
		out->menu_enabled[0] =
			snap->state != AT_STATUS_NO_PHONE &&
			snap->state != AT_STATUS_CONNECTING &&
			snap->reason != AT_STATUS_REASON_SAFE_MODE &&
			snap->reason !=
				AT_STATUS_REASON_PLUGIN_DISABLED;
		/* Turn off/on only exists in stage C; elsewhere the
		 * plugin can only reject it. Guard/activation
		 * failure also always reject (reboot first, wizard
		 * says so); auto-reverted stays enabled because
		 * turn-on/reconnect is the explicit retry. */
		out->menu_enabled[2] =
			snap->stage == 3 &&
			snap->forwarding_blocked !=
				AT_STATUS_FWD_BLOCKED_GUARD &&
			snap->forwarding_blocked !=
				AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED;
	}
}

uint32_t at_ui_menu_move(uint32_t selected, int32_t dir)
{
	int32_t s = (int32_t)selected + (dir > 0 ? 1 : dir < 0 ? -1 : 0);
	if (s < 0)
		s = (int32_t)AT_UI_MENU_COUNT - 1;
	if (s >= (int32_t)AT_UI_MENU_COUNT)
		s = 0;
	return (uint32_t)s;
}

AtUiAction at_ui_menu_action(const AtStatusSnapshot *snap, bool stale,
			     uint32_t selected)
{
	return at_ui_menu_action_ex(
		snap, stale ? AT_UI_VIEW_STALE : AT_UI_VIEW_FRESH,
		selected);
}

AtUiAction at_ui_menu_action_ex(const AtStatusSnapshot *snap,
				AtUiFreshnessView view,
				uint32_t selected)
{
	AtUiMainScreen m;
	if (selected >= AT_UI_MENU_COUNT)
		return AT_UI_ACTION_NONE;
	at_ui_build_main_ex(snap, view, 0, selected, &m);
	if (!m.menu_enabled[selected])
		return AT_UI_ACTION_NONE;
	switch (selected) {
	case 0: return AT_UI_ACTION_RECONNECT;
	case 1: return AT_UI_ACTION_DETAILS;
	default:
		return snap && snap->forwarding_enabled
			       ? AT_UI_ACTION_FORWARDING_OFF
			       : AT_UI_ACTION_FORWARDING_ON;
	}
}

AtStatusCommand at_ui_action_command(AtUiAction action)
{
	switch (action) {
	case AT_UI_ACTION_RECONNECT: return AT_STATUS_CMD_RECONNECT;
	case AT_UI_ACTION_FORWARDING_ON:
		return AT_STATUS_CMD_FORWARDING_ON;
	case AT_UI_ACTION_FORWARDING_OFF:
		return AT_STATUS_CMD_FORWARDING_OFF;
	default: return AT_STATUS_CMD_NONE;
	}
}

uint32_t at_ui_next_cmd_seq(uint32_t last_cmd_seq_in_status,
			    uint32_t last_sent_seq)
{
	/* Serial comparison, not unsigned max: after a wrap
	 * (sent 0, status still showing 0xFFFFFFFE) unsigned
	 * max would reissue 0xFFFFFFFF, which the plugin's
	 * serial dedupe reads as older than 0 and ignores. */
	uint32_t candidate = last_sent_seq + 1u;
	if ((int32_t)(last_cmd_seq_in_status - candidate) >= 0)
		candidate = last_cmd_seq_in_status + 1u;
	return candidate;
}

uint32_t at_ui_format_cmd_notice(const AtStatusSnapshot *snap,
				 uint32_t our_last_sent_seq,
				 char *buf, uint32_t cap)
{
	Bld b;
	const char *what;
	b_init(&b, buf, cap);
	if (!snap || snap->last_cmd_seq != our_last_sent_seq ||
	    snap->last_cmd == AT_STATUS_CMD_NONE ||
	    snap->last_cmd_result == AT_STATUS_CMD_RESULT_NONE)
		return 0;
	switch (snap->last_cmd) {
	case AT_STATUS_CMD_RECONNECT: what = "reconnect"; break;
	case AT_STATUS_CMD_FORWARDING_ON: what = "turn on"; break;
	case AT_STATUS_CMD_FORWARDING_OFF: what = "turn off"; break;
	default: what = "command"; break;
	}
	b_str(&b, what);
	switch (snap->last_cmd_result) {
	case AT_STATUS_CMD_RESULT_OK:
		b_str(&b, " accepted");
		break;
	case AT_STATUS_CMD_RESULT_REJECTED:
		if (snap->last_cmd == AT_STATUS_CMD_RECONNECT)
			b_str(&b,
			      " rejected - unplug the phone, wait, plug again");
		else if (snap->last_cmd ==
			 AT_STATUS_CMD_FORWARDING_ON)
			b_str(&b,
			      " rejected - forwarding is off this boot, reboot");
		else
			b_str(&b, " rejected - see connection details");
		break;
	case AT_STATUS_CMD_RESULT_IGNORED_STALE:
		b_str(&b, " ignored (stale) - try again");
		break;
	default:
		break;
	}
	return b.len;
}

/* ---- details screen ---- */

static void add_line(AtUiDetailsScreen *out, const char *label,
		     const char *value)
{
	Bld b;
	if (out->line_count >= AT_UI_DETAILS_MAX_LINES)
		return;
	b_init(&b, out->lines[out->line_count],
	       sizeof out->lines[0]);
	b_str(&b, label);
	/* Pad labels to a column so values line up in the
	 * monospace bitmap font. */
	while (b.len < 22)
		b_ch(&b, ' ');
	b_str(&b, value);
	out->line_count++;
}

static void add_ip_line(AtUiDetailsScreen *out, const char *label,
			uint32_t ip)
{
	char v[16];
	fmt_ip_or_dash(ip, v, sizeof v);
	add_line(out, label, v);
}

void at_ui_build_details(const AtStatusSnapshot *snap, bool stale,
			 AtUiDetailsScreen *out)
{
	at_ui_build_details_ex(snap,
			       stale ? AT_UI_VIEW_STALE
				     : AT_UI_VIEW_FRESH,
			       NULL, out);
}

void at_ui_build_details_ex(const AtStatusSnapshot *snap,
			    AtUiFreshnessView view,
			    const AtUiReadDiag *read_diag,
			    AtUiDetailsScreen *out)
{
	char v[64];
	Bld b;

	out->line_count = 0;
	copy_str(out->title, sizeof out->title, "connection details");
	copy_str(out->footer, sizeof out->footer, "B  back");

	if (!snap) {
		add_line(out, "status", "no status file");
		add_line(out, "check",
			 "anytether_ui.txt in plugin home folder,");
		add_line(out, "",
			 "plugin in launch.ini, then reboot");
		if (read_diag) {
			b_init(&b, v, sizeof v);
			b_str(&b, "ok ");
			b_u32(&b, read_diag->read_ok);
			b_str(&b, " openfail ");
			b_u32(&b, read_diag->open_fail);
			b_str(&b, " parsefail ");
			b_u32(&b, read_diag->parse_fail);
			b_str(&b, " torn ");
			b_u32(&b, read_diag->torn);
			add_line(out, "manager read", v);
			b_init(&b, v, sizeof v);
			b_str(&b, "nocand ");
			b_u32(&b, read_diag->no_candidate);
			b_str(&b, " seqadv ");
			b_u32(&b, read_diag->seq_advances);
			b_str(&b, " stale ");
			b_u32(&b, read_diag->stale_enters);
			b_str(&b, " age ");
			b_u32(&b, read_diag->age_ms);
			b_str(&b, "ms scan ");
			b_u32(&b, read_diag->scan_ms);
			b_str(&b, "ms");
			add_line(out, "manager fresh", v);
		}
		return;
	}

	b_init(&b, v, sizeof v);
	b_str(&b, state_word(snap, view));
	if (view == AT_UI_VIEW_STALE)
		b_str(&b, " (last known values below)");
	else if (view == AT_UI_VIEW_SUSPECT)
		b_str(&b, " (status delayed, last known below)");
	add_line(out, "state", v);
	if (snap->reason != AT_STATUS_REASON_NONE) {
		copy_lower(v, sizeof v,
			   at_status_reason_label(snap->reason));
		add_line(out, "reason", v);
	}
	add_line(out, "phone",
		 snap->phone_name[0] ? snap->phone_name : "usb phone");
	{
		char mac[24];
		at_status_format_mac(snap->mac, mac, sizeof mac);
		b_init(&b, v, sizeof v);
		b_hex(&b, snap->vid, 4);
		b_ch(&b, ':');
		b_hex(&b, snap->pid, 4);
		b_str(&b, "  mac ");
		b_str(&b, mac);
		add_line(out, "usb id", v);
	}
	/* Labelled IPs (v8.2): title LAN identity, title
	 * phone-subnet lease, plugin lease and phone gateway
	 * are four different facts; "--" is honest when the
	 * title has no phone-subnet lease (ethernet in). */
	add_ip_line(out, "xbox (title) LAN ip", snap->title_ip);
	add_ip_line(out, "xbox (title) phone ip",
		    snap->title_phone_ip);
	add_ip_line(out, "plugin phone ip", snap->plugin_ip);
	add_ip_line(out, "phone gateway", snap->gateway);
	add_ip_line(out, "phone dns",
		    snap->dns ? snap->dns : snap->gateway);
	at_status_format_duration_s(snap->lease_remaining_s, v,
				    sizeof v);
	add_line(out, "lease left", snap->lease_remaining_s ? v : "--");
	{
		char a[24], c[24];
		at_status_format_ping_ms(snap->ping_gw_ms, a, sizeof a);
		at_status_format_ping_ms(snap->ping_internet_ms, c,
					 sizeof c);
		b_init(&b, v, sizeof v);
		b_str(&b, "phone gw ");
		b_str(&b, a);
		b_str(&b, "  internet ");
		b_str(&b, c);
		if (snap->ping_internet_ms < 0)
			b_str(&b, " (not probed)");
		add_line(out, "ping", v);
	}
	{
		char rate[24], bytes[24];
		at_status_format_rate_bps(snap->down_bps, rate,
					  sizeof rate);
		at_status_format_bytes(snap->down_bytes, bytes,
				       sizeof bytes);
		b_init(&b, v, sizeof v);
		b_str(&b, rate);
		b_str(&b, "  (");
		b_str(&b, bytes);
		b_str(&b, " total)");
		add_line(out, "download", v);
		at_status_format_rate_bps(snap->up_bps, rate,
					  sizeof rate);
		at_status_format_bytes(snap->up_bytes, bytes,
				       sizeof bytes);
		b_init(&b, v, sizeof v);
		b_str(&b, rate);
		b_str(&b, "  (");
		b_str(&b, bytes);
		b_str(&b, " total)");
		add_line(out, "upload", v);
	}
	b_init(&b, v, sizeof v);
	if (snap->forwarding_blocked ==
	    AT_STATUS_FWD_BLOCKED_REVERTED)
		b_str(&b, "stopped (auto-revert), reconnect retries");
	else if (snap->forwarding_blocked ==
		 AT_STATUS_FWD_BLOCKED_GUARD)
		b_str(&b, "disabled this boot (boot guard)");
	else if (snap->forwarding_blocked ==
		 AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED)
		b_str(&b, "failed to start");
	else {
		b_str(&b, snap->forwarding_enabled ? "enabled" : "off");
		b_str(&b, ", ");
		b_str(&b, snap->forwarding_active ? "active" :
						    "not active");
	}
	b_str(&b, ", stage ");
	b_u32(&b, snap->stage);
	add_line(out, "forwarding", v);
	{
		char d[24];
		at_status_format_duration_s(snap->uptime_s, d,
					    sizeof d);
		b_init(&b, v, sizeof v);
		b_str(&b, d);
		b_str(&b, "  reconnects ");
		b_u32(&b, snap->reconnects);
		add_line(out, "plugin uptime", v);
	}
	if (snap->last_error != AT_STATUS_REASON_NONE) {
		copy_lower(v, sizeof v,
			   at_status_reason_label(snap->last_error));
		add_line(out, "last error", v);
	}
	if (snap->last_cmd != AT_STATUS_CMD_NONE) {
		b_init(&b, v, sizeof v);
		b_str(&b, at_status_cmd_name(snap->last_cmd));
		b_str(&b, " -> ");
		b_str(&b, at_status_cmd_result_name(
				  snap->last_cmd_result));
		add_line(out, "last command", v);
	}
	b_init(&b, v, sizeof v);
	b_str(&b, "rx ");
	b_u32(&b, snap->diag.rx_frames);
	b_str(&b, "  tx ");
	b_u32(&b, snap->diag.tx_frames);
	b_str(&b, "  dropped ");
	b_u32(&b, snap->diag.tx_dropped);
	add_line(out, "frames", v);
	b_init(&b, v, sizeof v);
	b_str(&b, "forwarded ");
	b_u32(&b, snap->diag.nat_forwarded);
	b_str(&b, "  delivered ");
	b_u32(&b, snap->diag.nat_delivered);
	b_str(&b, "  no-map ");
	b_u32(&b, snap->diag.nat_no_mapping);
	b_str(&b, snap->diag.verified_inbound ? "  verified" : "");
	b_str(&b, "  sessions ");
	b_u32(&b, snap->nat_sessions);
	add_line(out, "nat", v);
	/* Plugin publish health (v8.2 counters): rename
	 * failures + fallback writes explain torn reads;
	 * gap/write maxima explain suspect delays. */
	b_init(&b, v, sizeof v);
	b_str(&b, "ok ");
	b_u32(&b, snap->diag.publish_count);
	b_str(&b, " fail ");
	b_u32(&b, snap->diag.publish_fail);
	b_str(&b, " renfail ");
	b_u32(&b, snap->diag.publish_rename_fail);
	b_str(&b, " fallback ");
	b_u32(&b, snap->diag.publish_fallback);
	add_line(out, "plugin publish", v);
	b_init(&b, v, sizeof v);
	b_str(&b, "gapmax ");
	b_u32(&b, snap->diag.publish_gap_max_ms);
	b_str(&b, "ms writemax ");
	b_u32(&b, snap->diag.publish_write_max_ms);
	b_str(&b, "ms");
	add_line(out, "publish timing", v);
	if (read_diag) {
		b_init(&b, v, sizeof v);
		b_str(&b, "ok ");
		b_u32(&b, read_diag->read_ok);
		b_str(&b, " openfail ");
		b_u32(&b, read_diag->open_fail);
		b_str(&b, " parsefail ");
		b_u32(&b, read_diag->parse_fail);
		b_str(&b, " torn ");
		b_u32(&b, read_diag->torn);
		add_line(out, "manager read", v);
		b_init(&b, v, sizeof v);
		b_str(&b, "nocand ");
		b_u32(&b, read_diag->no_candidate);
		b_str(&b, " seqadv ");
		b_u32(&b, read_diag->seq_advances);
		b_str(&b, " stale ");
		b_u32(&b, read_diag->stale_enters);
		b_str(&b, " age ");
		b_u32(&b, read_diag->age_ms);
		b_str(&b, "ms scan ");
		b_u32(&b, read_diag->scan_ms);
		b_str(&b, "ms");
		add_line(out, "manager fresh", v);
	}
	b_init(&b, v, sizeof v);
	b_str(&b, "seq ");
	b_u32(&b, snap->seq);
	b_str(&b, "  boot ");
	b_u32(&b, snap->boot_id);
	add_line(out, "status", v);
}

/* ---- clock ---- */

uint32_t at_ui_format_clock(uint64_t system_time_100ns,
			    int32_t bias_minutes_west,
			    char *buf, uint32_t cap)
{
	Bld b;
	uint64_t minutes;
	uint32_t tod;
	b_init(&b, buf, cap);
	if (!system_time_100ns) {
		b_str(&b, "--:--");
		return b.len;
	}
	/* 100 ns units -> minutes; local = UTC - bias (bias is
	 * minutes west of UTC). Signed math on the minute count
	 * keeps pre-midnight wraps correct. */
	minutes = system_time_100ns / 600000000ull;
	{
		int64_t local = (int64_t)minutes -
				(int64_t)bias_minutes_west;
		int64_t mod = local % 1440;
		if (mod < 0)
			mod += 1440;
		tod = (uint32_t)mod;
	}
	{
		uint32_t hh = tod / 60u, mm = tod % 60u;
		b_ch(&b, (char)('0' + hh / 10u));
		b_ch(&b, (char)('0' + hh % 10u));
		b_ch(&b, ':');
		b_ch(&b, (char)('0' + mm / 10u));
		b_ch(&b, (char)('0' + mm % 10u));
	}
	return b.len;
}
