// SPDX-License-Identifier: GPL-3.0-or-later
// Tether360 Guide row spike: pure logic (see guide.h).
// No allocation, no floating point, no I/O, no printf.
#include "guide.h"
#include <stddef.h>

static bool is_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static char lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}
/* Case-insensitive token equality over [buf, buf+len). */
static bool tok_eq(const char *buf, uint32_t len, const char *tok)
{
	uint32_t i;
	for (i = 0; tok[i]; i++) {
		if (i >= len || lower(buf[i]) != tok[i])
			return false;
	}
	return i == len;
}

AtGuideMode at_guide_parse_mode_ex(const char *buf, uint32_t len,
				   bool *valid, bool *guard_reset)
{
	uint32_t b = 0, e = len;
	if (valid)
		*valid = false;
	if (guard_reset)
		*guard_reset = false;
	if (!buf)
		return AT_GUIDE_OFF;
	while (b < e && is_ws(buf[b]))
		b++;
	while (e > b && is_ws(buf[e - 1]))
		e--;
	if (b == e)
		return AT_GUIDE_OFF; /* empty: off, not valid */
	buf += b;
	len = e - b;
	AtGuideMode m;
	if (tok_eq(buf, len, "0") || tok_eq(buf, len, "off"))
		m = AT_GUIDE_OFF;
	else if (tok_eq(buf, len, "1") || tok_eq(buf, len, "probe"))
		m = AT_GUIDE_PROBE;
	else if (tok_eq(buf, len, "2") || tok_eq(buf, len, "row"))
		m = AT_GUIDE_ROW;
	else if (tok_eq(buf, len, "row-reset")) {
		/* Explicit one-time guard reset (Nor/Omar
		 * FTP-set only); no probe/panel-reset. */
		m = AT_GUIDE_ROW;
		if (guard_reset)
			*guard_reset = true;
	}
	else if (tok_eq(buf, len, "3") || tok_eq(buf, len, "panel"))
		m = AT_GUIDE_PANEL;
	else if (tok_eq(buf, len, "4") || tok_eq(buf, len, "xui"))
		m = AT_GUIDE_XUI;
	else if (tok_eq(buf, len, "5") || tok_eq(buf, len, "xui-copy"))
		m = AT_GUIDE_XUI_COPY;
	else if (tok_eq(buf, len, "6") || tok_eq(buf, len, "xui-row"))
		m = AT_GUIDE_XUI_ROW;
	else if (tok_eq(buf, len, "xui-row-reset")) {
		/* Explicit one-time guard reset for the
		 * xui-row blacklist (v8.21); same rules as
		 * row-reset: boot-latched, FTP-set only,
		 * never overrides safe mode/malformed guard
		 * (shell), flag rewritten to "xui-row" after
		 * the cleared guard persists. */
		m = AT_GUIDE_XUI_ROW;
		if (guard_reset)
			*guard_reset = true;
	}
	else
		return AT_GUIDE_OFF;
	if (valid)
		*valid = true;
	return m;
}

AtGuideMode at_guide_parse_mode(const char *buf, uint32_t len,
				bool *valid)
{
	return at_guide_parse_mode_ex(buf, len, valid, NULL);
}

const char *at_guide_mode_name(AtGuideMode mode)
{
	switch (mode) {
	case AT_GUIDE_PROBE: return "probe";
	case AT_GUIDE_ROW: return "row";
	case AT_GUIDE_PANEL: return "panel";
	case AT_GUIDE_XUI: return "xui";
	case AT_GUIDE_XUI_COPY: return "xui-copy";
	case AT_GUIDE_XUI_ROW: return "xui-row";
	default: return "off";
	}
}

/* ---- guard file ---- */

void at_guide_guard_init(AtGuideGuard *g)
{
	g->strikes = 0;
	g->blacklist_mask = 0;
	g->risky_mode = 0;
	g->exercised_mask = 0;
}

/* Parse an unsigned decimal at [*pos, len); stops at the
 * first non-digit. False on no digits or overflow. */
static bool parse_u32(const char *buf, uint32_t len, uint32_t *pos,
		      uint32_t *out)
{
	uint32_t i = *pos, v = 0;
	bool any = false;
	while (i < len && buf[i] >= '0' && buf[i] <= '9') {
		uint32_t d = (uint32_t)(buf[i] - '0');
		if (v > (0xFFFFFFFFu - d) / 10u)
			return false;
		v = v * 10u + d;
		i++;
		any = true;
	}
	if (!any)
		return false;
	*pos = i;
	*out = v;
	return true;
}

bool at_guide_guard_parse(const char *buf, uint32_t len,
			  AtGuideGuard *out)
{
	if (!buf || !out)
		return false;
	AtGuideGuard g;
	at_guide_guard_init(&g);
	/* Fail-closed (P1): every key exactly once, no unknown
	 * keys, nothing but blank lines after end=1. */
	enum { K_HEADER = 1, K_STRIKES = 2, K_BLACKLIST = 4,
	       K_RISKY = 8, K_EXERCISED = 16, K_END = 32,
	       K_ALL = 63 };
	uint32_t seen = 0;
	bool ended = false;
	uint32_t i = 0;
	while (i < len) {
		uint32_t line_start = i;
		while (i < len && buf[i] != '\n')
			i++;
		uint32_t line_len = i - line_start;
		if (i < len)
			i++; /* skip newline */
		const char *line = buf + line_start;
		while (line_len && is_ws(line[line_len - 1]))
			line_len--;
		uint32_t lead = 0;
		while (lead < line_len && is_ws(line[lead]))
			lead++;
		if (lead == line_len)
			continue; /* blank line */
		if (ended)
			return false; /* trailing content */
		line += lead;
		line_len -= lead;
		uint32_t eq = 0;
		while (eq < line_len && line[eq] != '=')
			eq++;
		if (eq == line_len)
			return false;
		uint32_t vpos = eq + 1, v = 0;
		if (!parse_u32(line, line_len, &vpos, &v) ||
		    vpos != line_len)
			return false;
		uint32_t key;
		if (tok_eq(line, eq, "anytether_guide_guard")) {
			if (v != 1)
				return false;
			key = K_HEADER;
		} else if (tok_eq(line, eq, "strikes")) {
			if (v > 99u)
				return false;
			g.strikes = v;
			key = K_STRIKES;
		} else if (tok_eq(line, eq, "blacklist")) {
			if (v & ~((1u << AT_GUIDE_ROW) |
				  (1u << AT_GUIDE_PANEL) |
				  (1u << AT_GUIDE_XUI_COPY) |
			  (1u << AT_GUIDE_XUI_ROW)))
				return false;
			g.blacklist_mask = v;
			key = K_BLACKLIST;
		} else if (tok_eq(line, eq, "risky")) {
			if (v > (uint32_t)AT_GUIDE_XUI_ROW ||
			    v == (uint32_t)AT_GUIDE_PROBE ||
			    v == (uint32_t)AT_GUIDE_XUI)
				return false;
			g.risky_mode = v;
			key = K_RISKY;
		} else if (tok_eq(line, eq, "exercised")) {
			if (v & ~((1u << AT_GUIDE_ROW) |
				  (1u << AT_GUIDE_PANEL) |
				  (1u << AT_GUIDE_XUI_COPY) |
			  (1u << AT_GUIDE_XUI_ROW)))
				return false;
			g.exercised_mask = v;
			key = K_EXERCISED;
		} else if (tok_eq(line, eq, "end")) {
			if (v != 1)
				return false;
			ended = true;
			key = K_END;
		} else {
			return false; /* unknown key: fail closed */
		}
		if (seen & key)
			return false; /* duplicate key */
		seen |= key;
	}
	if (seen != K_ALL)
		return false;
	*out = g;
	return true;
}

void at_guide_guard_merge(AtGuideGuard *dst, const AtGuideGuard *src)
{
	dst->blacklist_mask |= src->blacklist_mask;
	if (src->strikes > dst->strikes)
		dst->strikes = src->strikes;
	if (src->risky_mode > dst->risky_mode)
		dst->risky_mode = src->risky_mode;
	dst->exercised_mask &= src->exercised_mask;
}

static uint32_t put_str(char *buf, uint32_t cap, uint32_t n,
			const char *s)
{
	while (*s) {
		if (n + 1 >= cap)
			return 0;
		buf[n++] = *s++;
	}
	return n;
}
static uint32_t put_u32(char *buf, uint32_t cap, uint32_t n,
			uint32_t v)
{
	char tmp[10];
	uint32_t t = 0;
	if (!v)
		tmp[t++] = '0';
	while (v) {
		tmp[t++] = (char)('0' + v % 10u);
		v /= 10u;
	}
	while (t) {
		if (n + 1 >= cap)
			return 0;
		buf[n++] = tmp[--t];
	}
	return n;
}

uint32_t at_guide_guard_serialize(const AtGuideGuard *g,
				  char *buf, uint32_t cap)
{
	if (!g || !buf || !cap)
		return 0;
	uint32_t n = 0;
	n = put_str(buf, cap, n, "anytether_guide_guard=1\nstrikes=");
	if (!n) return 0;
	n = put_u32(buf, cap, n, g->strikes);
	if (!n) return 0;
	n = put_str(buf, cap, n, "\nblacklist=");
	if (!n) return 0;
	n = put_u32(buf, cap, n, g->blacklist_mask);
	if (!n) return 0;
	n = put_str(buf, cap, n, "\nrisky=");
	if (!n) return 0;
	n = put_u32(buf, cap, n, g->risky_mode);
	if (!n) return 0;
	n = put_str(buf, cap, n, "\nexercised=");
	if (!n) return 0;
	n = put_u32(buf, cap, n, g->exercised_mask);
	if (!n) return 0;
	n = put_str(buf, cap, n, "\nend=1\n");
	if (!n) return 0;
	buf[n] = '\0';
	return n;
}

AtGuideBootDecision at_guide_boot_decide_ex(AtGuideGuard *g,
					    AtGuideMode requested,
					    bool guard_reset)
{
	AtGuideBootDecision d;
	d.effective = requested;
	d.strike_added = false;
	d.strike_exercised = false;
	d.downgraded = false;
	d.safe_mode = false;
	d.guard_reset_applied = false;
	if (g->risky_mode == (uint32_t)AT_GUIDE_ROW ||
	    g->risky_mode == (uint32_t)AT_GUIDE_PANEL ||
	    g->risky_mode == (uint32_t)AT_GUIDE_XUI_COPY ||
	    g->risky_mode == (uint32_t)AT_GUIDE_XUI_ROW) {
		/* Previous boot froze/was cut while patched. */
		g->strikes++;
		if (g->risky_mode >= (uint32_t)AT_GUIDE_XUI_COPY)
			g->blacklist_mask |= 1u << g->risky_mode;
		else
			for (uint32_t m = g->risky_mode;
			     m <= (uint32_t)AT_GUIDE_PANEL; m++)
				g->blacklist_mask |= 1u << m;
		d.strike_added = true;
		d.strike_exercised =
			(g->exercised_mask & (1u << g->risky_mode)) != 0;
	}
	g->risky_mode = 0;
	g->exercised_mask = 0;
	if (g->strikes >= AT_GUIDE_MAX_STRIKES) {
		d.safe_mode = true;
		d.effective = AT_GUIDE_OFF;
	} else {
		/* XUI (4) is read-only and never blacklisted:
		 * its bit is never set, so row/panel strikes
		 * leave it effective (diagnostics survive). */
		while (d.effective > AT_GUIDE_OFF &&
		       (g->blacklist_mask & (1u << (uint32_t)d.effective)))
			d.effective = (AtGuideMode)((uint32_t)d.effective - 1u);
	}
	d.downgraded = d.effective != requested;
	if (guard_reset &&
	    (requested == AT_GUIDE_ROW ||
	     requested == AT_GUIDE_XUI_ROW)) {
		/* Explicit one-time reset ("row-reset" /
		 * "xui-row-reset"), after the leftover risky
		 * marker above was consumed/reported: clear
		 * strikes + blacklist, lift safe mode. Shell
		 * persists + rewrites flag to the plain mode
		 * token so the reset cannot re-apply. Plain
		 * tokens (guard_reset=false) stay blocked by
		 * the blacklist. */
		g->strikes = 0;
		g->blacklist_mask = 0;
		d.effective = requested;
		d.safe_mode = false;
		d.downgraded = false;
		d.guard_reset_applied = true;
	}
	return d;
}

AtGuideBootDecision at_guide_boot_decide(AtGuideGuard *g,
					 AtGuideMode requested)
{
	return at_guide_boot_decide_ex(g, requested, false);
}

bool at_guide_guard_begin_risky(AtGuideGuard *g, AtGuideMode mode)
{
	if (mode != AT_GUIDE_ROW && mode != AT_GUIDE_PANEL &&
	    mode != AT_GUIDE_XUI_COPY &&
	    mode != AT_GUIDE_XUI_ROW)
		return false;
	if (g->strikes >= AT_GUIDE_MAX_STRIKES)
		return false;
	if (g->blacklist_mask & (1u << (uint32_t)mode))
		return false;
	g->risky_mode = (uint32_t)mode;
	g->exercised_mask &= ~(1u << (uint32_t)mode);
	return true;
}

bool at_guide_guard_mark_exercised(AtGuideGuard *g, AtGuideMode mode)
{
	if (mode != AT_GUIDE_ROW && mode != AT_GUIDE_PANEL &&
	    mode != AT_GUIDE_XUI_COPY &&
	    mode != AT_GUIDE_XUI_ROW)
		return false;
	if (g->risky_mode != (uint32_t)mode)
		return false;
	if (g->exercised_mask & (1u << (uint32_t)mode))
		return false;
	g->exercised_mask |= 1u << (uint32_t)mode;
	return true;
}

bool at_guide_guard_clear_due(const AtGuideGuard *g, AtGuideMode mode,
			      uint32_t patched_elapsed_ms,
			      uint32_t exercised_elapsed_ms)
{
	if (!g || (mode != AT_GUIDE_ROW && mode != AT_GUIDE_PANEL &&
		   mode != AT_GUIDE_XUI_COPY &&
	    mode != AT_GUIDE_XUI_ROW))
		return false;
	if (g->risky_mode != (uint32_t)mode)
		return false;
	if (!(g->exercised_mask & (1u << (uint32_t)mode)))
		return false; /* time alone never clears (P0-1) */
	return patched_elapsed_ms >= AT_GUIDE_STABLE_CLEAR_MS &&
	       exercised_elapsed_ms >= AT_GUIDE_EXERCISED_STABLE_MS;
}

void at_guide_guard_stable_clear(AtGuideGuard *g)
{
	g->risky_mode = 0;
	g->strikes = 0;
	g->exercised_mask = 0;
	/* blacklist_mask preserved on purpose */
}

bool at_guide_install_due(AtGuideMode mode, uint32_t elapsed_ms,
			  uint32_t title_stable_ms, bool title_seen)
{
	if (mode == AT_GUIDE_PROBE || mode == AT_GUIDE_XUI)
		return elapsed_ms >= AT_GUIDE_PROBE_MS;
	if (mode != AT_GUIDE_ROW && mode != AT_GUIDE_PANEL &&
	    mode != AT_GUIDE_XUI_COPY &&
	    mode != AT_GUIDE_XUI_ROW)
		return false;
	return elapsed_ms >= AT_GUIDE_SETTLE_MS && title_seen &&
	       title_stable_ms >= AT_GUIDE_TITLE_STABLE_MS;
}

bool at_guide_probe_should_retry(uint32_t attempts_done)
{
	return attempts_done >= 1u &&
	       attempts_done < AT_GUIDE_PROBE_MAX_ATTEMPTS;
}

/* ---- thunk/slot scan ---- */

/* lis r11,hi / ori r11,r11,lo / mtctr r11 / bctr */
#define THUNK_LIS_R11 0x3D600000u
#define THUNK_ORI_R11 0x616B0000u
#define THUNK_MTCTR_R11 0x7D6903A6u
#define THUNK_BCTR 0x4E800420u

static bool in_range(uint32_t addr, uint32_t base, uint32_t size)
{
	return size && addr >= base && addr - base < size;
}

static void sat_inc(uint32_t *v)
{
	if (*v != 0xFFFFFFFFu)
		(*v)++;
}

void at_guide_scan_image(const uint32_t *words, uint32_t word_count,
			 const uint32_t watch_addrs[AT_GUIDE_WATCH_COUNT],
			 uint32_t hud_base, uint32_t hud_size,
			 uint32_t xam_base, uint32_t xam_size,
			 AtGuideScan *out)
{
	uint32_t i, w;
	for (i = 0; i < AT_GUIDE_WATCH_COUNT; i++) {
		out->site_count[i] = 0;
		out->site_overflow[i] = 0;
		out->slot_count[i] = 0;
	}
	out->foreign_count = 0;
	out->foreign_total = 0;
	out->thunk_total = 0;
	out->xam_thunk_total = 0;
	out->kernel_thunk_total = 0;
	out->hud_thunk_total = 0;
	if (!words || !watch_addrs)
		return;
	for (i = 0; i < word_count; i++) {
		uint32_t word = words[i];
		/* Import-slot-shaped word: plain pointer to a
		 * watched stock address. A data word can match
		 * too, so the shell logs this as unattributed. */
		for (w = 0; w < AT_GUIDE_WATCH_COUNT; w++)
			if (watch_addrs[w] && word == watch_addrs[w]) {
				if (out->slot_count[w] <
				    AT_GUIDE_MAX_SITES) {
					AtGuideSite *st = &out->slot_sites
						[w][out->slot_count[w]];
					st->offset = i * 4u;
					st->target = word;
				}
				sat_inc(&out->slot_count[w]);
			}
		if (i + 3 >= word_count)
			continue;
		if ((word & 0xFFFF0000u) != THUNK_LIS_R11 ||
		    (words[i + 1] & 0xFFFF0000u) != THUNK_ORI_R11 ||
		    words[i + 2] != THUNK_MTCTR_R11 ||
		    words[i + 3] != THUNK_BCTR)
			continue;
		uint32_t target = ((word & 0xFFFFu) << 16) |
				  (words[i + 1] & 0xFFFFu);
		sat_inc(&out->thunk_total);
		bool watched = false;
		for (w = 0; w < AT_GUIDE_WATCH_COUNT; w++) {
			if (!watch_addrs[w] || target != watch_addrs[w])
				continue;
			watched = true;
			if (out->site_count[w] < AT_GUIDE_MAX_SITES) {
				AtGuideSite *st =
					&out->sites[w][out->site_count[w]++];
				st->offset = i * 4u;
				st->target = target;
			} else {
				sat_inc(&out->site_overflow[w]);
			}
		}
		if (watched)
			continue;
		/* xam/hud first: their images may sit inside
		 * the broad kernel range. */
		if (in_range(target, xam_base, xam_size)) {
			sat_inc(&out->xam_thunk_total);
			continue;
		}
		if (in_range(target, hud_base, hud_size)) {
			sat_inc(&out->hud_thunk_total);
			continue;
		}
		if (target >= AT_GUIDE_KERNEL_LO &&
		    target < AT_GUIDE_KERNEL_HI) {
			/* Stock kernel import, not a foreign hook. */
			sat_inc(&out->kernel_thunk_total);
			continue;
		}
		/* Foreign thunk: already hooked, or a thunk into
		 * another module. Not attributable to a watched
		 * ordinal from the scan alone (P0-2). */
		sat_inc(&out->foreign_total);
		if (out->foreign_count < AT_GUIDE_MAX_FOREIGN) {
			AtGuideSite *st = &out->foreign[out->foreign_count++];
			st->offset = i * 4u;
			st->target = target;
		}
	}
}

bool at_guide_scan_patchable(const AtGuideScan *scan, uint32_t idx)
{
	if (!scan || idx >= AT_GUIDE_WATCH_COUNT)
		return false;
	return scan->site_count[idx] > 0 &&
	       scan->site_overflow[idx] == 0;
}

bool at_guide_scan_slot_patchable(const AtGuideScan *scan,
				  uint32_t idx)
{
	if (!scan || idx >= AT_GUIDE_WATCH_COUNT)
		return false;
	if (scan->slot_count[idx] != 1)
		return false;
	uint32_t off = scan->slot_sites[idx][0].offset;
	return off >= AT_GUIDE_IAT_LO && off < AT_GUIDE_IAT_HI &&
	       (off & 3u) == 0;
}

static bool proof_valid(const AtGuideImportProof *proof,
			uint32_t target, uint32_t stock,
			uint32_t hud_base, uint32_t hud_size)
{
	if (!proof)
		return false;
	if (proof->ordinal != AT_GUIDE_ORD_MSG_BOX &&
	    proof->ordinal != AT_GUIDE_ORD_UNKNOWN_745 &&
	    proof->ordinal != AT_GUIDE_ORD_WMC_FALLBACK &&
	    proof->ordinal != AT_GUIDE_ORD_LAUNCH_TITLE)
		return false;
	if (proof->target != target || proof->stock != stock ||
	    proof->slot_value != target)
		return false;
	if ((proof->thunk_site & 3u) || (proof->slot_addr & 3u) ||
	    proof->thunk_site == proof->slot_addr)
		return false;
	/* Site (16-byte thunk) and slot must lie inside hud. */
	if (!in_range(proof->thunk_site, hud_base, hud_size) ||
	    hud_size - (proof->thunk_site - hud_base) < 16u)
		return false;
	if (!in_range(proof->slot_addr, hud_base, hud_size))
		return false;
	return true;
}

AtGuideChain at_guide_chain_decide(uint32_t target, uint32_t stock,
				   uint32_t hud_base, uint32_t hud_size,
				   uint32_t xam_base, uint32_t xam_size,
				   const AtGuideImportProof *proof,
				   AtGuideRefuseReason *reason_out)
{
	AtGuideRefuseReason r = AT_GUIDE_REFUSE_NONE;
	AtGuideChain c;
	if (!stock) {
		r = AT_GUIDE_REFUSE_NO_STOCK;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (!hud_base || !hud_size || !xam_base || !xam_size) {
		/* Real image sizes are mandatory (P0-2): without
		 * them hud/xam-internal targets look foreign. */
		r = AT_GUIDE_REFUSE_NO_IMAGE;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (!in_range(stock, xam_base, xam_size)) {
		r = AT_GUIDE_REFUSE_STOCK_OUTSIDE_XAM;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (!target) {
		r = AT_GUIDE_REFUSE_NULL;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (target & 3u) {
		r = AT_GUIDE_REFUSE_UNALIGNED;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (target == stock) {
		c = AT_GUIDE_CHAIN_STOCK;
	} else if (in_range(target, hud_base, hud_size)) {
		r = AT_GUIDE_REFUSE_HUD_INTERNAL;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (in_range(target, AT_GUIDE_OWN_BASE,
			    AT_GUIDE_OWN_SIZE)) {
		r = AT_GUIDE_REFUSE_SELF;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (in_range(target, xam_base, xam_size)) {
		r = AT_GUIDE_REFUSE_XAM_OTHER;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (target < AT_GUIDE_KERNEL_HI ||
		   target >= 0xC0000000u) {
		/* Kernel range and title/low ranges are never a
		 * chainable foreign Guide hook. */
		r = AT_GUIDE_REFUSE_IMPLAUSIBLE;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else if (!proof_valid(proof, target, stock,
				hud_base, hud_size)) {
		r = AT_GUIDE_REFUSE_FOREIGN_UNPROVEN;
		c = AT_GUIDE_CHAIN_REFUSE;
	} else {
		c = AT_GUIDE_CHAIN_FOREIGN;
	}
	if (reason_out)
		*reason_out = r;
	return c;
}

const char *at_guide_refuse_name(AtGuideRefuseReason reason)
{
	switch (reason) {
	case AT_GUIDE_REFUSE_NULL: return "null-target";
	case AT_GUIDE_REFUSE_UNALIGNED: return "unaligned-target";
	case AT_GUIDE_REFUSE_IMPLAUSIBLE: return "implausible-target";
	case AT_GUIDE_REFUSE_HUD_INTERNAL: return "hud-internal-target";
	case AT_GUIDE_REFUSE_XAM_OTHER: return "xam-other-ordinal";
	case AT_GUIDE_REFUSE_SELF: return "self-target";
	case AT_GUIDE_REFUSE_NO_STOCK: return "stock-unresolved";
	case AT_GUIDE_REFUSE_NO_IMAGE: return "image-size-unknown";
	case AT_GUIDE_REFUSE_STOCK_OUTSIDE_XAM:
		return "stock-outside-xam";
	case AT_GUIDE_REFUSE_FOREIGN_UNPROVEN:
		return "foreign-unproven-no-import-proof";
	default: return "none";
	}
}

bool at_guide_suppress_decide(const AtGuideSuppressContext *ctx,
			      AtGuideSuppressReason *reason_out)
{
	AtGuideSuppressReason r;
	bool suppress = false;
	if (!ctx || ctx->mode != AT_GUIDE_PANEL)
		r = AT_GUIDE_SUPPRESS_NOT_PANEL;
	else if (ctx->ordinal != AT_GUIDE_ORD_WMC_FALLBACK)
		r = AT_GUIDE_SUPPRESS_NOT_421;
	else if (!ctx->guide_ui_active)
		r = AT_GUIDE_SUPPRESS_GUIDE_CLOSED;
	else if (!ctx->signature || !ctx->signature->pinned)
		r = AT_GUIDE_SUPPRESS_UNPINNED;
	else if (!ctx->overlay_ready)
		r = AT_GUIDE_SUPPRESS_NO_OVERLAY;
	else if (!ctx->input_ready)
		r = AT_GUIDE_SUPPRESS_NO_INPUT;
	else if (ctx->caller < ctx->signature->caller_lo ||
		 ctx->caller >= ctx->signature->caller_hi)
		r = AT_GUIDE_SUPPRESS_CALLER_MISMATCH;
	else {
		r = AT_GUIDE_SUPPRESS_YES;
		suppress = true;
		for (uint32_t i = 0; i < AT_GUIDE_ARG_COUNT; i++) {
			if ((ctx->signature->arg_mask & (1u << i)) &&
			    ctx->args[i] != ctx->signature->arg_values[i]) {
				r = AT_GUIDE_SUPPRESS_ARGS_MISMATCH;
				suppress = false;
				break;
			}
		}
	}
	if (reason_out)
		*reason_out = r;
	return suppress;
}

const char *at_guide_suppress_reason_name(AtGuideSuppressReason r)
{
	switch (r) {
	case AT_GUIDE_SUPPRESS_YES: return "pinned-signature-match";
	case AT_GUIDE_SUPPRESS_NOT_PANEL: return "not-panel-mode";
	case AT_GUIDE_SUPPRESS_NOT_421: return "not-xam421";
	case AT_GUIDE_SUPPRESS_GUIDE_CLOSED: return "guide-not-open";
	case AT_GUIDE_SUPPRESS_UNPINNED: return "signature-unpinned";
	case AT_GUIDE_SUPPRESS_NO_OVERLAY: return "overlay-not-ready";
	case AT_GUIDE_SUPPRESS_NO_INPUT: return "input-not-ready";
	case AT_GUIDE_SUPPRESS_CALLER_MISMATCH: return "caller-mismatch";
	case AT_GUIDE_SUPPRESS_ARGS_MISMATCH: return "args-mismatch";
	default: return "unknown";
	}
}

const AtGuideSignature *at_guide_default_signature(void)
{
	/* Unpinned until row-mode logs pin caller/args (P0-3).
	 * Pinning = fill caller range + arg mask/values here
	 * from a logged Guide-open Settings-entry hit, set pinned. */
	static const AtGuideSignature sig = { false, 0, 0, 0,
					      { 0, 0, 0, 0, 0, 0, 0, 0 } };
	return &sig;
}

bool at_guide_panel_open_gate(AtGuideMode mode, bool signature_pinned,
			      bool guide_ui_active,
			      bool overlay_ready, bool input_ready,
			      AtGuideSuppressReason *reason_out)
{
	AtGuideSuppressReason r;
	if (mode != AT_GUIDE_PANEL)
		r = AT_GUIDE_SUPPRESS_NOT_PANEL;
	else if (!guide_ui_active)
		r = AT_GUIDE_SUPPRESS_GUIDE_CLOSED;
	else if (!signature_pinned)
		r = AT_GUIDE_SUPPRESS_UNPINNED;
	else if (!overlay_ready)
		r = AT_GUIDE_SUPPRESS_NO_OVERLAY;
	else if (!input_ready)
		r = AT_GUIDE_SUPPRESS_NO_INPUT;
	else
		r = AT_GUIDE_SUPPRESS_YES;
	if (reason_out)
		*reason_out = r;
	return r == AT_GUIDE_SUPPRESS_YES;
}

bool at_guide_branch_word(uint32_t site, uint32_t target,
			  uint32_t *word_out)
{
	int32_t disp;
	if (!word_out || (site & 3u) || (target & 3u) || !target)
		return false;
	disp = (int32_t)(target - site);
	/* LI is a signed 24-bit word offset: disp/4 must fit
	 * [-0x800000, 0x7FFFFF], i.e. disp in
	 * [-0x2000000, 0x1FFFFFC]. disp==0 (b .) is the spin
	 * trap, never a hook. */
	if (disp == 0 || disp < -0x2000000 || disp > 0x1FFFFFC)
		return false;
	*word_out = 0x48000000u | ((uint32_t)disp & 0x03FFFFFCu);
	return true;
}

bool at_guide_flag_unchanged(AtGuideMode requested, AtGuideMode now,
			     bool valid)
{
	return valid && requested != AT_GUIDE_OFF && now == requested;
}

bool at_guide_flag_unchanged_ex(AtGuideMode requested,
				bool requested_reset,
				AtGuideMode now, bool now_reset,
				bool valid)
{
	return at_guide_flag_unchanged(requested, now, valid) &&
	       requested_reset == now_reset;
}

bool at_guide_persist_retry_due(uint32_t failures,
				uint32_t last_try_ms, uint32_t now_ms)
{
	uint32_t delay;
	if (!failures)
		return true;
	if (failures >= AT_GUIDE_PERSIST_MAX_FAILURES)
		return false; /* latched: dead drive, stop stalling */
	delay = AT_GUIDE_PERSIST_RETRY_BASE_MS << (failures - 1u);
	if (delay > AT_GUIDE_PERSIST_RETRY_MAX_MS ||
	    delay < AT_GUIDE_PERSIST_RETRY_BASE_MS)
		delay = AT_GUIDE_PERSIST_RETRY_MAX_MS;
	return (int32_t)(now_ms - last_try_ms) >= (int32_t)delay;
}

/* ---- panel ---- */

void at_guide_panel_init(AtGuidePanel *p)
{
	p->page = AT_GUIDE_PANEL_CLOSED;
	p->selected = 0;
	p->last_close = AT_GUIDE_CLOSE_NONE;
	p->opens = 0;
	p->closes = 0;
	p->opened_ms = 0;
	p->last_activity_ms = 0;
	p->saw_guide_active = false;
}

void at_guide_panel_open(AtGuidePanel *p)
{
	at_guide_panel_open_at(p, p->last_activity_ms);
}

void at_guide_panel_open_at(AtGuidePanel *p, uint32_t now_ms)
{
	at_guide_panel_open_at_ex(p, now_ms, false);
}

void at_guide_panel_open_at_ex(AtGuidePanel *p, uint32_t now_ms,
			       bool saw_guide_active)
{
	p->page = AT_GUIDE_PANEL_MAIN;
	p->selected = 0;
	p->opens++;
	p->opened_ms = now_ms;
	p->last_activity_ms = now_ms;
	p->saw_guide_active = saw_guide_active;
}

AtGuidePanelAction at_guide_panel_tick(AtGuidePanel *p, uint32_t now_ms,
				       bool phone_present,
				       bool title_changed,
				       bool guide_ui_active)
{
	if (p->page == AT_GUIDE_PANEL_CLOSED)
		return AT_GUIDE_ACT_NONE;
	if (!phone_present)
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_PHONE_GONE);
	if (title_changed)
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_TITLE);
	if (guide_ui_active)
		p->saw_guide_active = true;
	else if (p->saw_guide_active)
		/* Guide was open under the panel and closed. */
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_GUIDE);
	if (now_ms - p->last_activity_ms >= AT_GUIDE_PANEL_TIMEOUT_MS)
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_TIMEOUT);
	return AT_GUIDE_ACT_NONE;
}

AtGuidePanelAction at_guide_panel_close(AtGuidePanel *p,
					AtGuideCloseReason reason)
{
	if (p->page == AT_GUIDE_PANEL_CLOSED)
		return AT_GUIDE_ACT_NONE;
	p->page = AT_GUIDE_PANEL_CLOSED;
	p->last_close = reason;
	p->closes++;
	return AT_GUIDE_ACT_CLOSE;
}

AtGuidePanelAction at_guide_panel_button(AtGuidePanel *p,
					 AtGuideButton btn,
					 const AtStatusSnapshot *snap,
					 bool stale)
{
	return at_guide_panel_button_at(p, btn, snap, stale,
					p->last_activity_ms);
}

AtGuidePanelAction at_guide_panel_button_at(AtGuidePanel *p,
					    AtGuideButton btn,
					    const AtStatusSnapshot *snap,
					    bool stale, uint32_t now_ms)
{
	return at_guide_panel_button_at_ex(
		p, btn, snap,
		stale ? AT_UI_VIEW_STALE : AT_UI_VIEW_FRESH, now_ms);
}

AtGuidePanelAction at_guide_panel_button_at_ex(
	AtGuidePanel *p, AtGuideButton btn,
	const AtStatusSnapshot *snap, AtUiFreshnessView view,
	uint32_t now_ms)
{
	if (p->page == AT_GUIDE_PANEL_CLOSED)
		return AT_GUIDE_ACT_NONE; /* input only while open */
	if (btn != AT_GUIDE_BTN_NONE)
		p->last_activity_ms = now_ms;
	if (p->page == AT_GUIDE_PANEL_DETAILS) {
		if (btn == AT_GUIDE_BTN_B || btn == AT_GUIDE_BTN_Y) {
			p->page = AT_GUIDE_PANEL_MAIN;
			return AT_GUIDE_ACT_NONE;
		}
		return AT_GUIDE_ACT_NONE;
	}
	/* MAIN */
	switch (btn) {
	case AT_GUIDE_BTN_UP:
		p->selected = at_ui_menu_move(p->selected, -1);
		return AT_GUIDE_ACT_NONE;
	case AT_GUIDE_BTN_DOWN:
		p->selected = at_ui_menu_move(p->selected, 1);
		return AT_GUIDE_ACT_NONE;
	case AT_GUIDE_BTN_B:
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_BUTTON);
	case AT_GUIDE_BTN_Y:
		p->page = AT_GUIDE_PANEL_DETAILS;
		return AT_GUIDE_ACT_NONE;
	case AT_GUIDE_BTN_X: {
		/* Turn off/on shortcut through the same menu
		 * enable gate as A (stage/blocked/stale honesty):
		 * X must not emit commands the plugin can only
		 * reject. Direction from snapshot truth. */
		AtUiAction a = at_ui_menu_action_ex(snap, view, 2);
		if (a == AT_UI_ACTION_FORWARDING_OFF)
			return AT_GUIDE_ACT_FORWARDING_OFF;
		if (a == AT_UI_ACTION_FORWARDING_ON)
			return AT_GUIDE_ACT_FORWARDING_ON;
		return AT_GUIDE_ACT_NONE;
	}
	case AT_GUIDE_BTN_A: {
		AtUiAction a = at_ui_menu_action_ex(snap, view,
						 p->selected);
		switch (a) {
		case AT_UI_ACTION_RECONNECT:
			return AT_GUIDE_ACT_RECONNECT;
		case AT_UI_ACTION_DETAILS:
			p->page = AT_GUIDE_PANEL_DETAILS;
			return AT_GUIDE_ACT_LAUNCH_MANAGER;
		case AT_UI_ACTION_FORWARDING_OFF:
			return AT_GUIDE_ACT_FORWARDING_OFF;
		case AT_UI_ACTION_FORWARDING_ON:
			return AT_GUIDE_ACT_FORWARDING_ON;
		default:
			return AT_GUIDE_ACT_NONE; /* disabled row */
		}
	}
	default:
		return AT_GUIDE_ACT_NONE;
	}
}

AtGuidePanelAction at_guide_panel_guard(AtGuidePanel *p,
					bool phone_present,
					bool title_changed)
{
	if (p->page == AT_GUIDE_PANEL_CLOSED)
		return AT_GUIDE_ACT_NONE;
	if (!phone_present)
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_PHONE_GONE);
	if (title_changed)
		return at_guide_panel_close(p, AT_GUIDE_CLOSE_TITLE);
	return AT_GUIDE_ACT_NONE;
}

AtStatusCommand at_guide_action_command(AtGuidePanelAction action)
{
	switch (action) {
	case AT_GUIDE_ACT_RECONNECT: return AT_STATUS_CMD_RECONNECT;
	case AT_GUIDE_ACT_FORWARDING_OFF:
		return AT_STATUS_CMD_FORWARDING_OFF;
	case AT_GUIDE_ACT_FORWARDING_ON:
		return AT_STATUS_CMD_FORWARDING_ON;
	default: return AT_STATUS_CMD_NONE;
	}
}

/* ---- input focus ---- */

uint16_t at_guide_input_swallow_mask(bool panel_open, uint16_t buttons)
{
	if (!panel_open)
		return 0;
	return (uint16_t)(buttons & AT_GUIDE_PAD_SWALLOW_MASK);
}

void at_guide_input_seed(AtGuideInputEdges *e, uint32_t pad_index,
			 uint16_t buttons)
{
	e->prev = buttons;
	e->pad_index = pad_index;
	e->seeded = true;
}

uint16_t at_guide_input_edges(AtGuideInputEdges *e, uint32_t pad_index,
			      uint16_t buttons)
{
	if (!e->seeded || e->pad_index != pad_index) {
		/* First sighting / pad switch: seed, no edges,
		 * so held buttons never leak a press. */
		at_guide_input_seed(e, pad_index, buttons);
		return 0;
	}
	uint16_t pressed = (uint16_t)(buttons & ~e->prev);
	e->prev = buttons;
	return pressed;
}

/* ---- hook hit ring + panel action queue ---- */

void at_guide_hit_ring_init(AtGuideHitRing *r)
{
	for (uint32_t i = 0; i < AT_GUIDE_HIT_RING_SIZE; i++)
		r->entries[i].seq = 0;
	r->head = 0;
	r->tail = 0;
	r->dropped = 0;
}

void at_guide_hit_ring_push(AtGuideHitRing *r, const AtGuideHit *hit)
{
	/* Hook context: claim a slot atomically, fill, publish
	 * seq last. No log/IO/allocation (P0-5). */
	uint32_t claim = __sync_fetch_and_add(&r->head, 1u);
	AtGuideHit *e = &r->entries[claim & (AT_GUIDE_HIT_RING_SIZE - 1u)];
	e->ordinal = hit->ordinal;
	e->caller = hit->caller;
	for (uint32_t i = 0; i < AT_GUIDE_ARG_COUNT; i++)
		e->args[i] = hit->args[i];
	e->guide_ui_active = hit->guide_ui_active;
	e->suppressed = hit->suppressed;
	e->suppress_reason = hit->suppress_reason;
	__sync_synchronize();
	e->seq = claim + 1u;
}

bool at_guide_hit_ring_pop(AtGuideHitRing *r, AtGuideHit *out)
{
	uint32_t head = r->head;
	if (r->tail == head)
		return false;
	if (head - r->tail > AT_GUIDE_HIT_RING_SIZE) {
		/* Burst overwrote undrained entries: skip to the
		 * oldest surviving slot and count the loss. */
		uint32_t skip = head - AT_GUIDE_HIT_RING_SIZE - r->tail;
		r->dropped += skip;
		r->tail += skip;
	}
	AtGuideHit *e = &r->entries[r->tail & (AT_GUIDE_HIT_RING_SIZE - 1u)];
	if (e->seq != r->tail + 1u)
		return false; /* producer mid-publish; retry next poll */
	*out = *e;
	__sync_synchronize();
	if (e->seq != r->tail + 1u)
		return false; /* torn by overwrite; counted next pop */
	r->tail++;
	return true;
}

void at_guide_action_queue_init(AtGuideActionQueue *q)
{
	q->head = q->tail = q->count = q->dropped = 0;
}

bool at_guide_action_queue_push(AtGuideActionQueue *q,
				AtGuidePanelAction action)
{
	if (action == AT_GUIDE_ACT_NONE)
		return false;
	if (q->count >= AT_GUIDE_ACTION_QUEUE_SIZE) {
		q->dropped++;
		return false;
	}
	q->items[q->head] = action;
	q->head = (q->head + 1u) % AT_GUIDE_ACTION_QUEUE_SIZE;
	q->count++;
	return true;
}

bool at_guide_action_queue_pop(AtGuideActionQueue *q,
			       AtGuidePanelAction *out)
{
	if (!q->count)
		return false;
	*out = q->items[q->tail];
	q->tail = (q->tail + 1u) % AT_GUIDE_ACTION_QUEUE_SIZE;
	q->count--;
	return true;
}

/* ---- draw list ---- */

typedef struct {
	AtGuideDrawCmd *out;
	uint32_t cap;
	uint32_t n;
} DrawBuilder;

static void draw_rect(DrawBuilder *b, uint32_t x, uint32_t y,
		      uint32_t w, uint32_t h, uint32_t color)
{
	if (b->n >= b->cap)
		return;
	AtGuideDrawCmd *c = &b->out[b->n++];
	c->kind = AT_GUIDE_DRAW_RECT;
	c->x = x; c->y = y; c->w = w; c->h = h;
	c->color = color;
	c->scale = 0;
	c->text[0] = '\0';
}
static void draw_text(DrawBuilder *b, uint32_t x, uint32_t y,
		      uint32_t color, uint32_t scale, const char *text)
{
	if (b->n >= b->cap || !text || !text[0])
		return;
	AtGuideDrawCmd *c = &b->out[b->n++];
	c->kind = AT_GUIDE_DRAW_TEXT;
	c->x = x; c->y = y; c->w = 0; c->h = 0;
	c->color = color;
	c->scale = scale;
	uint32_t i = 0;
	while (text[i] && i + 1 < sizeof c->text) {
		c->text[i] = text[i];
		i++;
	}
	c->text[i] = '\0';
}

/* Panel geometry: right blade, 1280x720 space. */
#define PX 760u /* panel left */
#define PW 520u /* panel width */
#define PAD 36u
#define CX (PX + PAD)
#define CW (PW - 2u * PAD)

/* Word-wrap into at most two lines: first line <= width
 * chars (break at last space), remainder on line two
 * (truncated to cap). No allocation. */
static void wrap_two(const char *text, uint32_t width,
		     char *l1, uint32_t cap1, char *l2, uint32_t cap2)
{
	uint32_t len = 0;
	while (text && text[len])
		len++;
	l1[0] = '\0';
	l2[0] = '\0';
	if (!len)
		return;
	uint32_t cut = len;
	if (len > width) {
		cut = width;
		while (cut > 0 && text[cut] != ' ')
			cut--;
		if (!cut)
			cut = width; /* one long word: hard cut */
	}
	uint32_t n = cut < cap1 - 1 ? cut : cap1 - 1;
	for (uint32_t i = 0; i < n; i++)
		l1[i] = text[i];
	l1[n] = '\0';
	uint32_t rest = cut;
	while (rest < len && text[rest] == ' ')
		rest++;
	uint32_t m = len - rest;
	if (m > cap2 - 1)
		m = cap2 - 1;
	for (uint32_t i = 0; i < m; i++)
		l2[i] = text[rest + i];
	l2[m] = '\0';
}

uint32_t at_guide_build_draw(const AtGuidePanel *p,
			     const AtStatusSnapshot *snap, bool stale,
			     const char *notice,
			     AtGuideDrawCmd *out, uint32_t cap)
{
	return at_guide_build_draw_ex(
		p, snap, stale ? AT_UI_VIEW_STALE : AT_UI_VIEW_FRESH,
		0, notice, out, cap);
}

uint32_t at_guide_build_draw_ex(const AtGuidePanel *p,
				const AtStatusSnapshot *snap,
				AtUiFreshnessView view,
				uint32_t age_ms, const char *notice,
				AtGuideDrawCmd *out, uint32_t cap)
{
	if (!p || !out || !cap ||
	    p->page == AT_GUIDE_PANEL_CLOSED)
		return 0;
	if (cap > AT_GUIDE_DRAW_MAX)
		cap = AT_GUIDE_DRAW_MAX;
	DrawBuilder b;
	b.out = out;
	b.cap = cap;
	b.n = 0;
	/* White panel + green blade edge. */
	draw_rect(&b, PX, 0, PW, AT_GUIDE_DRAW_H, AT_UI_WHITE);
	draw_rect(&b, PX, 0, 6, AT_GUIDE_DRAW_H, AT_UI_GREEN);

	if (p->page == AT_GUIDE_PANEL_DETAILS) {
		AtUiDetailsScreen d;
		at_ui_build_details_ex(snap, view, NULL, &d);
		draw_text(&b, CX, 48, AT_UI_TEXT, 3, d.title);
		uint32_t y = 120;
		for (uint32_t i = 0; i < d.line_count && y < 640; i++) {
			draw_text(&b, CX, y, AT_UI_TEXT_DIM, 2,
				  d.lines[i]);
			y += 26;
		}
		draw_text(&b, CX, 664, AT_UI_TEXT_DIM, 2, d.footer);
		return b.n;
	}

	AtUiMainScreen m;
	at_ui_build_main_ex(snap, view, age_ms, p->selected, &m);
	/* Lowercase title + honest state word. */
	draw_text(&b, CX, 40, AT_UI_TEXT, 3, m.title);
	draw_text(&b, CX, 88, m.state_is_error ? AT_UI_ERROR :
						 AT_UI_GREEN,
		  2, m.state_word);
	/* Wizard wrapped to two lines (P1): scale-2 text fits
	 * ~36 chars in the panel width; longer wizard lines
	 * word-wrap instead of running off the blade. */
	{
		char line1[40], line2[72];
		wrap_two(m.wizard, 36, line1, sizeof line1,
			 line2, sizeof line2);
		draw_text(&b, CX, 116, AT_UI_TEXT_DIM, 2, line1);
		if (line2[0])
			draw_text(&b, CX, 140, AT_UI_TEXT_DIM, 2, line2);
	}
	/* Explicit forwarding line from the snapshot: after an
	 * auto-revert this must read off/not-active even while
	 * the phone link itself is ONLINE. */
	const char *fwd = "forwarding --";
	if (snap && view != AT_UI_VIEW_STALE)
		fwd = snap->forwarding_active ? "forwarding active" :
		      snap->forwarding_enabled ?
			      "forwarding not active" :
			      "forwarding off";
	else if (snap)
		fwd = "forwarding unknown - status stale";
	draw_text(&b, CX, 168, AT_UI_TEXT_DIM, 2, fwd);

	/* Green phone tile. */
	draw_rect(&b, CX, 196, CW, 96, AT_UI_GREEN);
	draw_text(&b, CX + 20, 210, AT_UI_ON_GREEN, 3, m.phone_name);
	draw_text(&b, CX + 20, 248, AT_UI_ON_GREEN, 2, m.phone_line2);
	draw_text(&b, CX + 20, 270, AT_UI_ON_GREEN, 2, m.phone_line3);

	/* Grey stat rows: download, upload + ping. */
	draw_rect(&b, CX, 304, CW, 60, AT_UI_GREY_ROW);
	draw_text(&b, CX + 20, 313, AT_UI_TEXT_DIM, 2, "download");
	draw_text(&b, CX + 220, 313, AT_UI_TEXT, 2, m.download_value);
	draw_text(&b, CX + 220, 337, AT_UI_TEXT_DIM, 2,
		  m.download_sub);
	draw_rect(&b, CX, 374, CW, 60, AT_UI_GREY_ROW);
	draw_text(&b, CX + 20, 383, AT_UI_TEXT_DIM, 2, "upload");
	draw_text(&b, CX + 220, 383, AT_UI_TEXT, 2, m.upload_value);
	draw_text(&b, CX + 220, 407, AT_UI_TEXT_DIM, 2, m.upload_sub);

	/* Menu rows: reconnect / details / turn off|on. Notice
	 * sits in its own band above the footer (P1: no
	 * notice/footer overlap). */
	uint32_t y = 446;
	for (uint32_t i = 0; i < AT_UI_MENU_COUNT; i++) {
		bool sel = i == p->selected;
		draw_rect(&b, CX, y, CW, 46,
			  sel ? AT_UI_GREEN : AT_UI_GREY_ROW);
		draw_text(&b, CX + 20, y + 11,
			  sel ? AT_UI_ON_GREEN :
				(m.menu_enabled[i] ? AT_UI_TEXT :
						     AT_UI_TEXT_DIM),
			  2, m.menu_label[i]);
		y += 56;
	}
	/* y == 614 here; notice band 620, footer 664. */
	if (notice && notice[0])
		draw_text(&b, CX, 620, AT_UI_TEXT_DIM, 2, notice);
	/* A/B/Y/X footer (X = turn off/on shortcut). */
	draw_text(&b, CX, 664, AT_UI_TEXT_DIM, 2,
		  (snap && snap->forwarding_enabled) ?
			  "A select   B back   Y details   X turn off" :
			  "A select   B back   Y details   X turn on");
	return b.n;
}

bool at_guide_settings_repurpose_ok(AtGuideSettingsEntry entry,
				    bool signature_pinned,
				    bool fallback_available)
{
	/* Only Family Settings, only pinned, only with a
	 * fallback that restores the stock page. */
	return entry == AT_GUIDE_SETTINGS_FAMILY &&
	       signature_pinned && fallback_available;
}

const char *at_guide_settings_entry_name(AtGuideSettingsEntry entry)
{
	switch (entry) {
	case AT_GUIDE_SETTINGS_PREFERENCES: return "Preferences";
	case AT_GUIDE_SETTINGS_FAMILY: return "Family Settings";
	case AT_GUIDE_SETTINGS_SYSTEM: return "System Settings";
	case AT_GUIDE_SETTINGS_TURN_OFF: return "Turn Off Console";
	}
	return "unknown";
}

/* ---- extended read-only probe (probe v2) ---- */

uint32_t at_guide_ordinal_for_addr(const AtGuideOrdinalAddr *table,
				   uint32_t table_count, uint32_t addr)
{
	if (!table || !addr)
		return 0;
	if (table_count > AT_GUIDE_ORDINAL_TABLE_MAX)
		table_count = AT_GUIDE_ORDINAL_TABLE_MAX;
	for (uint32_t i = 0; i < table_count; i++)
		if (table[i].addr == addr)
			return table[i].ordinal;
	return 0;
}

void at_guide_scan_slots(const uint32_t *words, uint32_t word_count,
			 uint32_t xam_base, uint32_t xam_size,
			 const AtGuideOrdinalAddr *table,
			 uint32_t table_count, AtGuideSlotDump *out)
{
	out->kept = 0;
	out->total = 0;
	out->overflow = 0;
	out->matched = 0;
	if (!words || !xam_base || !xam_size)
		return;
	for (uint32_t i = 0; i < word_count; i++) {
		uint32_t value = words[i];
		if (!in_range(value, xam_base, xam_size))
			continue;
		sat_inc(&out->total);
		if (out->kept >= AT_GUIDE_SLOT_MAX) {
			sat_inc(&out->overflow);
			continue;
		}
		AtGuideSlot *s = &out->slots[out->kept++];
		s->offset = i * 4u;
		s->value = value;
		s->ordinal = at_guide_ordinal_for_addr(table,
						       table_count,
						       value);
		if (s->ordinal)
			sat_inc(&out->matched);
	}
}

void at_guide_ui_tracker_init(AtGuideUiTracker *t)
{
	t->seeded = false;
	t->active = false;
	t->opens = 0;
	t->closes = 0;
	t->last_change_ms = 0;
	t->open_since_ms = 0;
}

AtGuideUiEvent at_guide_ui_tracker_update(AtGuideUiTracker *t,
					  bool active, uint32_t now_ms,
					  uint32_t *duration_ms)
{
	if (duration_ms)
		*duration_ms = 0;
	if (!t->seeded) {
		t->seeded = true;
		t->active = active;
		t->last_change_ms = now_ms;
		if (active)
			t->open_since_ms = now_ms;
		return AT_GUIDE_UI_NONE;
	}
	if (active == t->active)
		return AT_GUIDE_UI_NONE;
	t->active = active;
	t->last_change_ms = now_ms;
	if (active) {
		t->opens++;
		t->open_since_ms = now_ms;
		return AT_GUIDE_UI_OPENED;
	}
	t->closes++;
	if (duration_ms)
		*duration_ms = now_ms - t->open_since_ms;
	return AT_GUIDE_UI_CLOSED;
}

void at_guide_marker_init(AtGuideMarkerState *s)
{
	s->seq = 0;
	s->dropped = 0;
}

bool at_guide_marker_next_ex(AtGuideMarkerState *s, uint32_t pad,
			     uint32_t pressed, uint32_t buttons,
			     uint32_t ms, bool ui_active,
			     AtGuideMarker *out)
{
	if (s->seq >= AT_GUIDE_MARKER_MAX) {
		s->dropped++;
		return false;
	}
	s->seq++;
	if (out) {
		out->seq = s->seq;
		out->button = pressed & AT_GUIDE_PAD_A ?
				      AT_GUIDE_BTN_A :
			      pressed & AT_GUIDE_PAD_B ?
				      AT_GUIDE_BTN_B :
				      AT_GUIDE_BTN_NONE;
		out->pad = pad;
		out->pressed = pressed;
		out->buttons = buttons;
		out->ms = ms;
		out->ui_active = ui_active;
	}
	return true;
}

bool at_guide_marker_next(AtGuideMarkerState *s, uint32_t button,
			  uint32_t ms, bool ui_active,
			  AtGuideMarker *out)
{
	uint32_t pressed = button == AT_GUIDE_BTN_A ?
				   AT_GUIDE_PAD_A :
			   button == AT_GUIDE_BTN_B ?
				   AT_GUIDE_PAD_B : 0;
	bool ok = at_guide_marker_next_ex(s, 0, pressed, pressed,
					  ms, ui_active, out);
	if (ok && out)
		out->button = button; /* preserve caller's label */
	return ok;
}

/* ---- hud XUI row-addition probe (v8.8, read-only) ---- */

static const char *const xui_labels[AT_GUIDE_XUI_LABEL_COUNT] = {
	"Preferences", "Family", "System",
	"Turn Off", "Settings", "Media"
};

const char *at_guide_xui_label(uint32_t label)
{
	return label < AT_GUIDE_XUI_LABEL_COUNT ?
		xui_labels[label] : "unknown";
}

const char *at_guide_xui_encoding_name(AtGuideXuiEncoding enc)
{
	switch (enc) {
	case AT_GUIDE_XUI_ENC_UTF16BE: return "utf16be";
	case AT_GUIDE_XUI_ENC_UTF16LE: return "utf16le";
	default: return "ascii";
	}
}

static uint32_t xui_label_len(uint32_t label)
{
	uint32_t n = 0;
	while (xui_labels[label][n])
		n++;
	return n;
}

/* Encoded byte length of a label in an encoding. */
static uint32_t xui_enc_len(uint32_t label, uint32_t enc)
{
	uint32_t n = xui_label_len(label);
	return enc == AT_GUIDE_XUI_ENC_ASCII ? n : n * 2u;
}

static bool xui_match_at(const uint8_t *bytes, uint32_t len,
			 uint32_t off, uint32_t label, uint32_t enc)
{
	uint32_t n = xui_label_len(label);
	/* Wide strings are 2-aligned; without this a UTF-16BE
	 * string also matches UTF-16LE shifted by one byte. */
	if (enc != AT_GUIDE_XUI_ENC_ASCII && (off & 1u))
		return false;
	if (off > len || xui_enc_len(label, enc) > len - off)
		return false;
	for (uint32_t i = 0; i < n; i++) {
		uint8_t c = (uint8_t)xui_labels[label][i];
		if (enc == AT_GUIDE_XUI_ENC_ASCII) {
			if (bytes[off + i] != c)
				return false;
		} else if (enc == AT_GUIDE_XUI_ENC_UTF16BE) {
			if (bytes[off + 2u * i] != 0 ||
			    bytes[off + 2u * i + 1u] != c)
				return false;
		} else {
			if (bytes[off + 2u * i] != c ||
			    bytes[off + 2u * i + 1u] != 0)
				return false;
		}
	}
	return true;
}

/* Context window: 8 aligned BE words, hit word at index 4
 * when room allows; clamped at both image ends, zero-filled
 * past the end. Returns ctx_offset. */
static uint32_t xui_ctx_bytes(const uint8_t *bytes, uint32_t len,
			      uint32_t hit_off,
			      uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS])
{
	uint32_t aligned = hit_off & ~3u;
	uint32_t start = aligned >= 16u ? aligned - 16u : 0;
	for (uint32_t i = 0; i < AT_GUIDE_XUI_CTX_WORDS; i++) {
		uint32_t o = start + 4u * i;
		uint32_t w = 0;
		for (uint32_t b = 0; b < 4u; b++)
			w = (w << 8) |
			    (o + b < len ? bytes[o + b] : 0u);
		ctx[i] = w;
	}
	return start;
}

static uint32_t xui_ctx_words(const uint32_t *words,
			      uint32_t word_count, uint32_t hit_word,
			      uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS])
{
	uint32_t start = hit_word >= 4u ? hit_word - 4u : 0;
	for (uint32_t i = 0; i < AT_GUIDE_XUI_CTX_WORDS; i++) {
		uint32_t idx = start + i;
		ctx[i] = idx < word_count ? words[idx] : 0;
	}
	return start * 4u;
}

void at_guide_xui_scan_strings(const uint8_t *bytes, uint32_t len,
			       AtGuideXuiStringDump *out)
{
	for (uint32_t i = 0; i < AT_GUIDE_XUI_LABEL_COUNT; i++) {
		out->per_label_total[i] = 0;
		out->per_label_kept[i] = 0;
	}
	out->kept = 0;
	out->total = 0;
	out->overflow = 0;
	if (!bytes || !len)
		return;
	for (uint32_t off = 0; off < len; off++) {
		for (uint32_t label = 0;
		     label < AT_GUIDE_XUI_LABEL_COUNT; label++) {
			for (uint32_t enc = 0; enc < 3u; enc++) {
				if (!xui_match_at(bytes, len, off,
						  label, enc))
					continue;
				sat_inc(&out->total);
				sat_inc(&out->per_label_total[label]);
				if (out->kept >=
				    AT_GUIDE_XUI_STRING_MAX) {
					sat_inc(&out->overflow);
					continue;
				}
				AtGuideXuiString *h =
					&out->hits[out->kept++];
				h->offset = off;
				h->label = label;
				h->encoding = enc;
				h->ctx_offset = xui_ctx_bytes(
					bytes, len, off, h->ctx);
				sat_inc(&out->per_label_kept[label]);
			}
		}
	}
}

/* Kept-string index for an exact pointer value, or -1. */
static int32_t xui_string_for_ptr(uint32_t value, uint32_t hud_base,
				  const AtGuideXuiStringDump *strings)
{
	if (!strings || value < hud_base)
		return -1;
	uint32_t off = value - hud_base;
	/* Hits are kept in ascending offset order (scan
	 * order): binary search, so the word scan stays
	 * cheap on the plugin thread. */
	uint32_t lo = 0, hi = strings->kept;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;
		if (strings->hits[mid].offset < off)
			lo = mid + 1u;
		else if (strings->hits[mid].offset > off)
			hi = mid;
		else
			return (int32_t)mid;
	}
	return -1;
}

void at_guide_xui_scan_pointers(const uint32_t *words,
				uint32_t word_count,
				uint32_t hud_base,
				const AtGuideXuiStringDump *strings,
				AtGuideXuiPtrDump *out)
{
	out->kept = 0;
	out->total = 0;
	out->overflow = 0;
	if (!words || !strings || !strings->kept)
		return;
	for (uint32_t i = 0; i < word_count; i++) {
		int32_t si = xui_string_for_ptr(words[i], hud_base,
						strings);
		if (si < 0)
			continue;
		sat_inc(&out->total);
		if (out->kept >= AT_GUIDE_XUI_PTR_MAX) {
			sat_inc(&out->overflow);
			continue;
		}
		AtGuideXuiPtr *h = &out->hits[out->kept++];
		h->offset = i * 4u;
		h->value = words[i];
		h->label = strings->hits[si].label;
		h->string_offset = strings->hits[si].offset;
		h->ctx_offset = xui_ctx_words(words, word_count, i,
					      h->ctx);
	}
}

void at_guide_xui_scan_arrays(const uint32_t *words,
			      uint32_t word_count,
			      uint32_t hud_base,
			      const AtGuideXuiStringDump *strings,
			      AtGuideXuiArrayDump *out)
{
	out->kept = 0;
	out->total = 0;
	out->overflow = 0;
	if (!words || !strings || !strings->kept || word_count < 4u)
		return;
	for (uint32_t i = 0; i + 4u <= word_count; i++) {
		int32_t si[4];
		uint32_t distinct = 0;
		bool ok = true;
		for (uint32_t k = 0; k < 4u; k++) {
			si[k] = xui_string_for_ptr(words[i + k],
						   hud_base, strings);
			if (si[k] < 0) {
				ok = false;
				break;
			}
		}
		if (!ok)
			continue;
		for (uint32_t k = 0; k < 4u; k++) {
			bool seen = false;
			for (uint32_t j = 0; j < k; j++)
				if (strings->hits[si[j]].label ==
				    strings->hits[si[k]].label)
					seen = true;
			if (!seen)
				distinct++;
		}
		if (distinct < 3u)
			continue;
		sat_inc(&out->total);
		if (out->kept >= AT_GUIDE_XUI_ARRAY_MAX) {
			sat_inc(&out->overflow);
			continue;
		}
		AtGuideXuiArray *h = &out->hits[out->kept++];
		h->offset = i * 4u;
		h->distinct = distinct;
		for (uint32_t k = 0; k < 4u; k++) {
			h->label[k] = strings->hits[si[k]].label;
			h->string_offset[k] =
				strings->hits[si[k]].offset;
		}
		h->ctx_offset = xui_ctx_words(words, word_count, i,
					      h->ctx);
	}
}

void at_guide_xui_scan_table_strings(const uint8_t *bytes,
				     uint32_t len,
				     AtGuideXuiTableStringDump *out)
{
	for (uint32_t z = 0; z < sizeof *out; z++)
		((uint8_t *)out)[z] = 0;
	if (!bytes)
		return;
	uint32_t end = AT_GUIDE_XUI_TABLE_OFF + AT_GUIDE_XUI_TABLE_LEN;
	if (end > len)
		end = len;
	uint32_t i = AT_GUIDE_XUI_TABLE_OFF;
	while (i < end) {
		if (bytes[i] < 0x20u || bytes[i] > 0x7Eu) {
			i++;
			continue;
		}
		uint32_t start = i;
		while (i < end && bytes[i] >= 0x20u && bytes[i] <= 0x7Eu)
			i++;
		uint32_t n = i - start;
		if (n < 3u)
			continue;
		out->total++;
		if (out->kept >= AT_GUIDE_XUI_TABLE_STR_MAX) {
			out->overflow++;
			continue;
		}
		AtGuideXuiTableString *h = &out->hits[out->kept++];
		h->offset = start;
		h->len = n;
		uint32_t c = n < 63u ? n : 63u;
		for (uint32_t z = 0; z < c; z++)
			h->text[z] = (char)bytes[start + z];
		h->text[c] = 0;
	}
}

void at_guide_xui_scan_table_pointers(const uint32_t *words,
				      uint32_t word_count,
				      uint32_t hud_base,
				      AtGuideXuiTablePtrDump *out)
{
	for (uint32_t z = 0; z < sizeof *out; z++)
		((uint8_t *)out)[z] = 0;
	if (!words)
		return;
	uint32_t lo = hud_base + AT_GUIDE_XUI_TABLE_OFF;
	uint32_t hi = lo + AT_GUIDE_XUI_TABLE_LEN;
	for (uint32_t i = 0; i < word_count; i++) {
		uint32_t v = words[i];
		if (v < lo || v >= hi)
			continue;
		out->total++;
		if (out->kept >= AT_GUIDE_XUI_TABLE_PTR_MAX) {
			out->overflow++;
			continue;
		}
		AtGuideXuiTablePtr *h = &out->hits[out->kept++];
		h->offset = i * 4u;
		h->value = v;
		h->target_offset = v - hud_base;
		h->ctx_offset = xui_ctx_words(words, word_count, i, h->ctx);
	}
}

void at_guide_xui_scan_code_refs_range(const uint32_t *words,
				       uint32_t word_count,
				       uint32_t hud_base,
				       uint32_t lo_off, uint32_t hi_off,
				       AtGuideXuiCodeRefDump *out)
{
	for (uint32_t z = 0; z < sizeof *out; z++)
		((uint8_t *)out)[z] = 0;
	if (!words || !hud_base)
		return;
	uint32_t hi16 = hud_base >> 16;
	for (uint32_t i = 0; i < word_count; i++) {
		uint32_t w = words[i];
		/* lis rD,imm = addis rD,0,imm: op 15, RA 0 */
		if ((w >> 26) != 15u || ((w >> 16) & 31u) != 0u)
			continue;
		uint32_t imm = w & 0xFFFFu;
		if (imm != hi16 && imm != hi16 + 1u)
			continue;
		out->lis_sites++;
		uint32_t reg = (w >> 21) & 31u;
		uint32_t base = imm << 16;
		for (uint32_t j = 1; j <= 4 && i + j < word_count; j++) {
			uint32_t v = words[i + j];
			uint32_t op = v >> 26;
			uint32_t ra = (v >> 16) & 31u;
			uint32_t rd = (v >> 21) & 31u;
			uint32_t addr = 0, kind = 0;
			bool match = false;
			if (op == 24u && rd == reg && ra == reg) {
				addr = base | (v & 0xFFFFu);
				kind = 0; match = true;
			} else if (op == 14u && rd == reg && ra == reg) {
				addr = base + (uint32_t)(int32_t)
					(int16_t)(v & 0xFFFFu);
				kind = 1; match = true;
			}
			if (!match)
				continue;
			if (addr < hud_base + lo_off ||
			    addr >= hud_base + hi_off)
				continue;
			out->total++;
			if (out->kept >= AT_GUIDE_XUI_CODEREF_MAX) {
				out->overflow++;
				continue;
			}
			AtGuideXuiCodeRef *h = &out->hits[out->kept++];
			h->offset = i * 4u;
			h->target_offset = addr - hud_base;
			h->reg = reg;
			h->kind = kind;
			h->ctx_offset = xui_ctx_words(words, word_count,
						      i, h->ctx);
		}
	}
}

void at_guide_xui_scan_code_refs(const uint32_t *words,
				 uint32_t word_count,
				 uint32_t hud_base,
				 AtGuideXuiCodeRefDump *out)
{
	at_guide_xui_scan_code_refs_range(
		words, word_count, hud_base, AT_GUIDE_XUI_TABLE_OFF,
		AT_GUIDE_XUI_TABLE_OFF + AT_GUIDE_XUI_TABLE_LEN, out);
}

void at_guide_xui_scan_branch_refs(const uint32_t *words,
				   uint32_t word_count,
				   uint32_t lo_off, uint32_t hi_off,
				   AtGuideXuiBranchRefDump *out)
{
	for (uint32_t z = 0; z < sizeof *out; z++)
		((uint8_t *)out)[z] = 0;
	if (!words)
		return;
	for (uint32_t i = 0; i < word_count; i++) {
		uint32_t w = words[i];
		if ((w >> 26) != 18u || (w & 2u)) /* b/bl, AA=0 */
			continue;
		int32_t disp = (int32_t)(w & 0x03FFFFFCu);
		if (disp & 0x02000000)
			disp -= 0x04000000;
		int64_t target = (int64_t)(i * 4u) + disp;
		if (target < (int64_t)lo_off || target >= (int64_t)hi_off)
			continue;
		out->total++;
		if (out->kept >= AT_GUIDE_XUI_BRANCH_MAX) {
			out->overflow++;
			continue;
		}
		AtGuideXuiBranchRef *h = &out->hits[out->kept++];
		h->offset = i * 4u;
		h->target_offset = (uint32_t)target;
		h->link = w & 1u;
	}
}

bool at_guide_xui_stub_targets(const uint32_t *words,
			       uint32_t word_count,
			       uint32_t stub_index,
			       uint32_t out_off[3])
{
	if (!words || !out_off || stub_index >= AT_GUIDE_XUI_STUB_COUNT)
		return false;
	uint32_t base = AT_GUIDE_XUI_STUB_OFF / 4u +
			stub_index * AT_GUIDE_XUI_STUB_WORDS;
	if (base + AT_GUIDE_XUI_STUB_WORDS > word_count)
		return false;
	for (uint32_t k = 0; k < 3u; k++) {
		uint32_t w = words[base + 3u + k];
		out_off[k] = (w >> 26) == 14u ? (w & 0xFFFFu) : 0u;
	}
	return true;
}

void at_guide_xui_scan_li_r3(const uint32_t *words,
			     uint32_t word_count,
			     uint32_t lo_imm, uint32_t hi_imm,
			     AtGuideXuiLiDump *out)
{
	*out = (AtGuideXuiLiDump){0};
	if (!words)
		return;
	for (uint32_t i = 0; i < word_count; i++) {
		uint32_t w = words[i];
		if ((w & 0xFFFF0000u) != 0x38600000u)
			continue;
		uint32_t imm = w & 0xFFFFu;
		if (imm < lo_imm || imm > hi_imm)
			continue;
		out->total++;
		if (out->kept < AT_GUIDE_XUI_LI_MAX) {
			out->hits[out->kept].offset = i * 4u;
			out->hits[out->kept].imm = imm;
			out->kept++;
		} else
			out->overflow++;
	}
}

bool at_guide_xui_dump_due(uint32_t dumps_done, bool guide_open,
			   uint32_t now_ms, uint32_t due_ms)
{
	return guide_open && due_ms != 0 &&
	       dumps_done < AT_GUIDE_XUI_MAX_DUMPS &&
	       (int32_t)(now_ms - due_ms) >= 0;
}

/* Names from the open xsdk imports list (xam.xex entries),
 * plus 656/421 from prior research. NULL = unidentified. */
const char *at_guide_ordinal_known_name(uint32_t ordinal)
{
	switch (ordinal) {
	case 1u: return "NetDll_WSAStartup";
	case 2u: return "NetDll_WSACleanup";
	case 3u: return "NetDll_socket";
	case 4u: return "NetDll_closesocket";
	case 5u: return "NetDll_shutdown";
	case 6u: return "NetDll_ioctlsocket";
	case 7u: return "NetDll_setsockopt";
	case 8u: return "NetDll_getsockopt";
	case 9u: return "NetDll_getsockname";
	case 10u: return "NetDll_getpeername";
	case 11u: return "NetDll_bind";
	case 12u: return "NetDll_connect";
	case 13u: return "NetDll_listen";
	case 14u: return "NetDll_accept";
	case 15u: return "NetDll_select";
	case 18u: return "NetDll_recv";
	case 20u: return "NetDll_recvfrom";
	case 22u: return "NetDll_send";
	case 24u: return "NetDll_sendto";
	case 27u: return "NetDll_WSAGetLastError";
	case 51u: return "NetDll_XNetStartup";
	case 52u: return "NetDll_XNetCleanup";
	case 67u: return "NetDll_XNetDnsLookup";
	case 68u: return "NetDll_XNetDnsRelease";
	case 73u: return "NetDll_XNetGetTitleXnAddr";
	case 75u: return "NetDll_XNetGetEthernetLinkStatus";
	case 78u: return "NetDll_XNetGetOpt";
	case 401u: return "XamInputGetState";
	case 402u: return "XamInputSetState";
	case 420u: return "XamLoaderLaunchTitle";
	case 422u: return "XamLoaderSetLaunchData";
	case 423u: return "XamLoaderGetLaunchDataSize";
	case 424u: return "XamLoaderGetLaunchData";
	case 425u: return "XamLoaderTerminateTitle";
	case 507u: return "XamGetOverlappedResult";
	case 522u: return "XamUserGetXUID";
	case 526u: return "XamUserGetName";
	case 528u: return "XamUserGetSigninState";
	case 537u: return "XamUserReadProfileSettings";
	case 551u: return "XamUserGetSigninInfo";
	case 592u: return "XamEnumerate";
	case 601u: return "XamContentCreateEx";
	case 602u: return "XamContentClose";
	case 603u: return "XamContentDelete";
	case 604u: return "XamContentCreateEnumerator";
	case 605u: return "XamContentCreateDeviceEnumerator";
	case 606u: return "XamContentGetDeviceData";
	case 607u: return "XamContentGetDeviceName";
	case 613u: return "XamContentGetDeviceState";
	case 615u: return "XamContentFlush";
	case 650u: return "XamNotifyCreateListener";
	case 651u: return "XNotifyGetNext";
	case 700u: return "XamShowSigninUI";
	case 705u: return "XamShowKeyboardUI";
	case 714u: return "XamShowMessageBoxUI";
	case 748u: return "XamIsUIActive";
	case 973u: return "XGetLanguage";
	case 1087u: return "GetTimeZoneInformation";
	case 1495u: return "XamGetLocaleEx";
	case AT_GUIDE_ORD_NOTIFY: return "XNotifyQueueUI";
	case AT_GUIDE_ORD_WMC_FALLBACK:
		return "unknown-wmc-fallback";
	default: return NULL;
	}
}

/* ---- XUIZ archive entry lookup ---- */
static uint32_t xuiz_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
uint32_t at_guide_xuiz_name_table_len(const uint8_t *arc,
				      uint32_t len)
{
	if (!arc || len < AT_GUIDE_XUIZ_HEADER_LEN)
		return 0;
	if (arc[0] != 'X' || arc[1] != 'U' || arc[2] != 'I' ||
	    arc[3] != 'Z')
		return 0;
	if (xuiz_be32(arc + 4) != 3u)
		return 0;
	uint32_t total = xuiz_be32(arc + 8);
	uint32_t zero = xuiz_be32(arc + 12);
	uint32_t ntl = xuiz_be32(arc + 16);
	if (!total || total > len || zero != 0 || !ntl ||
	    AT_GUIDE_XUIZ_HEADER_LEN + ntl > total)
		return 0;
	return ntl;
}
bool at_guide_xuiz_find(const uint8_t *arc, uint32_t len,
			const char *name, AtGuideXuizEntry *out)
{
	uint32_t ntl = at_guide_xuiz_name_table_len(arc, len);
	if (!ntl || !name || !out)
		return false;
	uint32_t total = xuiz_be32(arc + 8);
	uint32_t count = ((uint32_t)arc[20] << 8) | arc[21];
	uint32_t data_off = AT_GUIDE_XUIZ_HEADER_LEN + ntl;
	uint32_t pos = AT_GUIDE_XUIZ_HEADER_LEN;
	uint32_t expect_off = 0;
	uint32_t want_len = 0;
	while (name[want_len])
		want_len++;
	for (uint32_t i = 0; i < count; i++) {
		if (pos + 9u > data_off)
			return false;
		uint32_t size = xuiz_be32(arc + pos);
		uint32_t offset = xuiz_be32(arc + pos + 4);
		uint32_t nl = arc[pos + 8];
		/* Entry name has NO trailing NUL (hardware v8.17:
		 * Strings.xus then next size immediately). */
		if (!nl || pos + 9u + nl > data_off)
			return false;
		/* Cumulative offsets, data inside archive. */
		if (offset != expect_off ||
		    data_off + offset + size > total ||
		    data_off + offset + size < data_off)
			return false;
		expect_off += size;
		bool match = nl == want_len;
		for (uint32_t k = 0; match && k < nl; k++)
			if (arc[pos + 9u + k] != (uint8_t)name[k])
				match = false;
		if (match) {
			out->entry_off = pos;
			out->size = size;
			out->offset = offset;
			out->data_off = data_off + offset;
			return true;
		}
		pos += 9u + nl;
	}
	return false;
}
bool at_guide_xuiz_offset_for_buffer(uint32_t hud_base,
				     uint32_t archive_off,
				     uint32_t name_table_len,
				     uint32_t buffer_addr,
				     uint32_t *out_offset)
{
	if (!hud_base || !name_table_len || !buffer_addr ||
	    !out_offset)
		return false;
	uint32_t data_base = hud_base + archive_off +
			     AT_GUIDE_XUIZ_HEADER_LEN + name_table_len;
	if (buffer_addr <= data_base)
		return false;
	*out_offset = buffer_addr - data_base;
	return true;
}

/* ---- XUIB modified-scene row-add candidate (v8.19) ----
 * Evidence: hud CPU dump scenes SignedIn total 0x357,
 * SignedOut 0x2C7, Server 0x223 (no btnSystemSettings).
 * DATA is a token stream; the System Settings row segment
 * (18 bytes, 00 00 terminated) is pinned by scene size +
 * offset + pattern. Clone it below System Settings with
 * appended STRN strings; following row tokens shift +1.
 * NOT proven: segment grammar, VECT row geometry, select
 * command routing. Candidate only; deploy needs Omar
 * approval, boot guard + flag-off restore armed. */
static uint32_t xuib_be16(const uint8_t *p)
{
	return ((uint32_t)p[0] << 8) | (uint32_t)p[1];
}
static void xuib_put_be16(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}
static void xuib_put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
bool at_guide_xuib_add_tether_row(const uint8_t *scene,
				  uint32_t len, uint8_t *out,
				  uint32_t cap, uint32_t *out_len,
				  bool *added)
{
	/* v8.23 in-Guide panel: clone is a
	 * GuideMainSceneNavButton whose MainScenePressPath
	 * opens SmartGlassInfo.xur (replaced by our panel
	 * scene buffer), like Preferences -> Options.xur.
	 * No external .xex launch (Omar correction). */
	static const char *names[4] = {
		"btnTether360Manager", "Tether360",
		"GuideMainSceneNavButton", "SmartGlassInfo.xur"
	};
	if (!scene || !out || !out_len || !added || len < 0x50u ||
	    scene[0] != 'X' || scene[1] != 'U' ||
	    scene[2] != 'I' || scene[3] != 'B')
		return false;
	*added = false;
	uint32_t total = xuib_be16(scene + 0x10);
	if (total != len || xuib_be16(scene + 0x12) != 4u)
		return false;
	uint32_t sec_off[4], sec_size[4];
	static const char *sec_names[4] = {
		"STRN", "VECT", "FLOT", "DATA"
	};
	for (uint32_t i = 0; i < 4; i++) {
		const uint8_t *p = scene + 0x20 + i * 12u;
		for (uint32_t k = 0; k < 4; k++)
			if (p[k] != (uint8_t)sec_names[i][k])
				return false;
		sec_off[i] = xuiz_be32(p + 4);
		sec_size[i] = xuiz_be32(p + 8);
		if (sec_off[i] + sec_size[i] > len ||
		    (i && sec_off[i] !=
				  sec_off[i - 1] + sec_size[i - 1]))
			return false;
	}
	if (sec_off[3] + sec_size[3] != len)
		return false;
	/* STRN: [u32 size-6][u16 count][strings...] */
	const uint8_t *strn = scene + sec_off[0];
	if (sec_size[0] < 6u ||
	    xuiz_be32(strn) + 6u != sec_size[0])
		return false;
	uint32_t str_count = xuib_be16(strn + 4);
	uint32_t pos = 6, sys_name_idx = 0xFFFFFFFFu;
	uint32_t sys_label_idx = 0xFFFFFFFFu;
	for (uint32_t i = 0; i < str_count; i++) {
		uint32_t start = pos;
		while (pos < sec_size[0] && strn[pos])
			pos++;
		if (pos >= sec_size[0])
			return false;
		uint32_t slen = pos - start;
		const char *want[2] = {
			"btnSystemSettings", "System Settings"
		};
		for (uint32_t w = 0; w < 2; w++) {
			uint32_t wl = 0;
			while (want[w][wl])
				wl++;
			bool eq = slen == wl;
			for (uint32_t k = 0; eq && k < wl; k++)
				if (strn[start + k] !=
				    (uint8_t)want[w][k])
					eq = false;
			if (eq && w == 0)
				sys_name_idx = i;
			if (eq && w == 1)
				sys_label_idx = i;
		}
		pos++;
	}
	if (pos != sec_size[0])
		return false;
	if (sys_name_idx == 0xFFFFFFFFu ||
	    sys_label_idx == 0xFFFFFFFFu) {
		/* Server scene: identical copy, no row. */
		if (cap < len)
			return false;
		for (uint32_t i = 0; i < len; i++)
			out[i] = scene[i];
		*out_len = len;
		return true;
	}
	/* DATA grammar (decoded 2026-12-23 from all 34 hud
	 * XUR scenes + xam loader at 0x817E0970/0x817DFF50):
	 * element = varint class_idx(1-based STRN), u8 flags
	 * (bit0 properties, bit1 children, bit2 timeline,
	 * bit3 named ref); if bit0: varint property capacity,
	 * then one property set per class-hierarchy level:
	 * varint bitmask + one value per set bit in descriptor
	 * order (bool = raw byte, else varint; string values
	 * are 1-based STRN, 0 = null; Position = VECT index;
	 * Width/Height = FLOT index). If bit1: varint child
	 * count, then child elements recursively.
	 *
	 * Tab row (GuideDashCommandNavButton), 18 bytes:
	 *   class, flags=1, capacity=9,
	 *   A XuiElement bitmask 15: Id(name+1), Width,
	 *     Height, Position(VECT idx)
	 *   B XuiControl bitmask 1218 (f4 c2): Visual,
	 *     NavUp(name+1), NavDown(name+1), Text(label+1)
	 *   C 0, D 0,
	 *   E GuideDash bitmask 1: DashCommand (System=47)
	 * Root: XuiCanvas element, one XuiScene child whose
	 * child-count token is DATA+19; rows follow at DATA+20.
	 *
	 * v8.19/v8.20 error: pinned offsets DATA+87/+70 were
	 * the System element's last 2 bytes (E bitmask +
	 * DashCommand) plus the NEXT element's head, i.e. the
	 * clone crossed the element boundary and corrupted
	 * the stream (Guide auto-close ~500-1500 ms, 21x,
	 * v8.20 boot 1; identical xui-copy scenes stable
	 * 25.75 s). The System element itself starts at
	 * DATA+71 (SignedIn) / DATA+54 (SignedOut).
	 *
	 * Clone edits: Id -> btnTether360Manager, Position
	 * +1, NavUp -> btnSystemSettings, NavDown unchanged,
	 * Text -> Tether360, class ->
	 * GuideMainSceneNavButton, E value -> PressPath
	 * SmartGlassInfo.xur (in-Guide panel, v8.23; the
	 * v8.22 DashCommand-48 Manager launch was rejected
	 * by Omar: stays in Guide like AnyLink).
	 * System NavDown -> clone (nav chain both ways).
	 * Following rows shift
	 * Position +1; the first following row's NavUp ->
	 * clone Id. Appended VECT slot is the next row y
	 * (SignedIn 224, SignedOut 168; rows are y=1+28*n).
	 * Header varints: [0] elements, [1] total property
	 * values (+9 for the clone), [2] named elements. */
	uint32_t seg_off, child_old;
	/* Pinned following-row token edits (DATA offsets):
	 * pos_off[i] Position token, old value pos_old[i];
	 * first following row NavUp token navup_off. */
	uint32_t pos_off[4], pos_old[4], n_pos, navup_off;
	uint32_t exp_visual, exp_navup, exp_navdown, exp_pos;
	if (len == 0x357u) { /* SignedIn: 8 rows */
		seg_off = 71u;
		child_old = 8u;
		exp_visual = 4u; exp_navup = 8u;
		exp_navdown = 15u; exp_pos = 3u;
		/* Account, Kinect, Shutdown, XamShutdown */
		pos_off[0] = 96u;  pos_old[0] = 4u;
		pos_off[1] = 115u; pos_old[1] = 5u;
		pos_off[2] = 132u; pos_old[2] = 6u;
		pos_off[3] = 150u; pos_old[3] = 7u;
		n_pos = 4u;
		navup_off = 100u; /* Account NavUp */
	} else if (len == 0x2C7u) { /* SignedOut: 6 rows */
		seg_off = 54u;
		child_old = 6u;
		exp_visual = 3u; exp_navup = 4u;
		exp_navdown = 11u; exp_pos = 2u;
		/* Kinect, Shutdown, XamShutdown */
		pos_off[0] = 79u;  pos_old[0] = 3u;
		pos_off[1] = 96u;  pos_old[1] = 4u;
		pos_off[2] = 114u; pos_old[2] = 5u;
		n_pos = 3u;
		navup_off = 84u; /* Kinect NavUp (B1219: ClassOverride first) */
	} else
		return false;
	const uint32_t seg_len = 18u;
	const uint8_t *data = scene + sec_off[3];
	/* Exact System element pattern; refuse anything else. */
	if (seg_off + seg_len > sec_size[3] ||
	    data[19] != (uint8_t)child_old ||
	    data[seg_off + 1] != 0x01u || /* flags */
	    data[seg_off + 2] != 0x09u || /* capacity */
	    data[seg_off + 3] != 0x0Fu || /* A bitmask 15 */
	    data[seg_off + 4] != (uint8_t)(sys_name_idx + 1u) ||
	    data[seg_off + 5] != 0x02u || /* Width FLOT */
	    data[seg_off + 6] != 0x04u || /* Height FLOT */
	    data[seg_off + 7] != (uint8_t)exp_pos ||
	    data[seg_off + 8] != 0xF4u ||
	    data[seg_off + 9] != 0xC2u || /* B bitmask 1218 */
	    data[seg_off + 10] != (uint8_t)exp_visual ||
	    data[seg_off + 11] != (uint8_t)exp_navup ||
	    data[seg_off + 12] != (uint8_t)exp_navdown ||
	    data[seg_off + 13] != (uint8_t)(sys_label_idx + 1u) ||
	    data[seg_off + 14] != 0u || /* C bitmask */
	    data[seg_off + 15] != 0u || /* D bitmask */
	    data[seg_off + 16] != 0x01u || /* E bitmask */
	    data[seg_off + 17] != 47u) /* DashCommand System */
		return false;
	for (uint32_t i = 0; i < n_pos; i++)
		if (pos_off[i] >= sec_size[3] ||
		    data[pos_off[i]] != (uint8_t)pos_old[i])
			return false;
	if (navup_off >= sec_size[3] ||
	    data[navup_off] != (uint8_t)(sys_name_idx + 1u))
		return false;
	uint32_t add_str = 0;
	for (uint32_t i = 0; i < 4; i++) {
		uint32_t l = 0;
		while (names[i][l])
			l++;
		add_str += l + 1u;
	}
	uint32_t new_len = len + add_str + seg_len + 12u; /* +VECT */
	if (cap < new_len || new_len > 0xFFFFu ||
	    str_count + 4u > 0x7Fu)
		return false;
	uint32_t new_name_idx = str_count;
	uint32_t new_label_idx = str_count + 1u;
	uint32_t new_class_idx = str_count + 2u;
	uint32_t new_path_idx = str_count + 3u;
	/* Rebuild: header, STRN+appended, VECT+appended,
	 * FLOT, DATA with clone after the System element. */
	uint32_t o = 0;
	for (uint32_t i = 0; i < sec_off[0]; i++)
		out[o++] = scene[i];
	for (uint32_t i = 0; i < sec_size[0]; i++)
		out[o++] = strn[i];
	for (uint32_t i = 0; i < 4; i++) {
		uint32_t l = 0;
		while (names[i][l])
			l++;
		for (uint32_t k = 0; k < l; k++)
			out[o++] = (uint8_t)names[i][k];
		out[o++] = 0;
	}
	for (uint32_t s = 1; s < 3; s++) {
		for (uint32_t i = 0; i < sec_size[s]; i++)
			out[o++] = scene[sec_off[s] + i];
		if (s == 1) {
			/* Append VECT (0,y,0) for the shifted
			 * last row: SignedIn y=224 (index 8),
			 * SignedOut y=168 (index 6). */
			static const uint8_t vect_si[12] = {
				0,0,0,0, 0x43,0x60,0,0, 0,0,0,0
			};
			static const uint8_t vect_so[12] = {
				0,0,0,0, 0x43,0x28,0,0, 0,0,0,0
			};
			const uint8_t *v = len == 0x357u ?
				vect_si : vect_so;
			for (uint32_t i = 0; i < 12u; i++)
				out[o++] = v[i];
		}
	}
	uint32_t data_out = o;
	for (uint32_t i = 0; i < sec_size[3]; i++) {
		uint8_t b = data[i];
		for (uint32_t k = 0; k < n_pos; k++)
			if (i == pos_off[k])
				b = (uint8_t)(b + 1u); /* Position */
		if (i == navup_off)
			b = (uint8_t)(new_name_idx + 1u);
		if (i == seg_off + 12u) /* System NavDown */
			b = (uint8_t)(new_name_idx + 1u);
		out[o++] = b;
		if (i == seg_off + seg_len - 1u) {
			for (uint32_t k = 0; k < seg_len; k++) {
				uint8_t c = data[seg_off + k];
				if (k == 4u) /* Id */
					c = (uint8_t)(new_name_idx + 1u);
				if (k == 7u) /* Position +1 */
					c = (uint8_t)(c + 1u);
				if (k == 11u) /* NavUp = System */
					c = (uint8_t)(sys_name_idx + 1u);
				if (k == 13u) /* Text */
					c = (uint8_t)(new_label_idx + 1u);
				if (k == 0u) /* class -> MainScene */
					c = (uint8_t)(new_class_idx + 1u);
				if (k == 17u) /* PressPath -> panel */
					c = (uint8_t)(new_path_idx + 1u);
				/* NavDown (k12) unchanged. */
				out[o++] = c;
			}
		}
	}
	if (o != new_len)
		return false;
	/* Header + section table fixups. Header varints at
	 * +0x14/+0x15/+0x16 are single bytes in both scenes
	 * (10/77/10 SignedIn, 8/60/8 SignedOut). */
	xuib_put_be16(out + 0x10, new_len);
	out[0x14] = (uint8_t)(out[0x14] + 1u); /* elements */
	out[0x15] = (uint8_t)(out[0x15] + 9u); /* prop values */
	out[0x16] = (uint8_t)(out[0x16] + 1u); /* named */
	uint32_t off = sec_off[0];
	for (uint32_t s = 0; s < 4; s++) {
		uint32_t size = sec_size[s] +
			(s == 0 ? add_str :
			 s == 1 ? 12u :
			 s == 3 ? seg_len : 0u);
		xuib_put_be32(out + 0x20 + s * 12u + 4u, off);
		xuib_put_be32(out + 0x20 + s * 12u + 8u, size);
		off += size;
	}
	xuib_put_be32(out + sec_off[0],
		      sec_size[0] + add_str - 6u);
	xuib_put_be16(out + sec_off[0] + 4u, str_count + 4u);
	/* XuiScene child count token (DATA+19, validated). */
	out[data_out + 19u] = (uint8_t)(child_old + 1u);
	*out_len = new_len;
	*added = true;
	return true;
}

/* v8.24 panel branding (Omar screenshot 2026-12-23): the
 * SmartGlassInfo host scene rendered "Xbox SmartGlass"
 * heading + SmartGlass logo images. Root cause for the
 * heading: the shell searched the prefix "Xbox SmartGlass"
 * and matched inside the body string "Xbox SmartGlass is
 * available...", so the heading string was never replaced.
 * Rebuild STRN with exact-string replacements instead:
 * heading -> "Tether360"; imgSmartGlass path -> stock
 * Xbox Live network icon; imgTitle path KEPT as
 * sharedres://XboxSmartGlass_LogoTM.png because the shell
 * patches that xam sharedres XUIZ entry to Omar's approved
 * whole white Tether360 logo (mark + text, transparent)
 * and refuses the whole install if the xam entry does not
 * match exactly, so the stock SmartGlass logo can never
 * show. Internal ids (scnSmartGlassInfo,
 * labelSmartGlassDetails, imgSmartGlass) stay: class/id
 * lookup may key on them. Section offsets/sizes and the
 * total are fixed up; DATA/etc copied byte-identical.
 * Omar 2026-12-23: whole logo, readable size. Stock
 * imgTitle box is 160x33 (FLOT[13]/[14], imgTitle-only)
 * at VECT[4]=(156,70), panel x=138 w=574, header bar
 * y=61 h=52. Widen box to 360x46 and center it:
 * VECT[4] -> (245,64), box center (425,87) = panel/bar
 * center. VECT[4] is imgTitle-only.
 * Refuses unless all three exact strings are present,
 * VECT[4] is exactly (156,70,0) and FLOT[13]/[14] are
 * exactly 160/33. */
bool at_guide_xuib_brand_panel(const uint8_t *scene,
			       uint32_t len, uint8_t *out,
			       uint32_t cap, uint32_t *out_len)
{
	static const char *from[3] = {
		"Xbox SmartGlass",
		"sharedres://XboxSmartGlass_LogoTM.png",
		"sharedres://ico_74x_SmartGlassMTag.png"
	};
	static const char *to[3] = {
		"Tether360",
		/* imgTitle: kept; xam entry patched to the
		 * custom Tether360 logo (see shell). */
		"sharedres://XboxSmartGlass_LogoTM.png",
		"sharedres://ico_64x_xboxlive.png"
	};
	if (!scene || !out || !out_len || len < 0x50u ||
	    scene[0] != 'X' || scene[1] != 'U' ||
	    scene[2] != 'I' || scene[3] != 'B')
		return false;
	uint32_t total = xuib_be16(scene + 0x10);
	uint32_t nsec = xuib_be16(scene + 0x12);
	if (total != len || nsec == 0u || nsec > 8u ||
	    0x20u + nsec * 12u > len)
		return false;
	uint32_t sec_off[8], sec_size[8];
	for (uint32_t i = 0; i < nsec; i++) {
		const uint8_t *p = scene + 0x20 + i * 12u;
		sec_off[i] = xuiz_be32(p + 4);
		sec_size[i] = xuiz_be32(p + 8);
		if (sec_off[i] + sec_size[i] > len ||
		    (i && sec_off[i] !=
			  sec_off[i - 1] + sec_size[i - 1]))
			return false;
	}
	if (sec_off[nsec - 1] + sec_size[nsec - 1] != len)
		return false;
	const uint8_t *p0 = scene + 0x20;
	if (p0[0] != 'S' || p0[1] != 'T' || p0[2] != 'R' ||
	    p0[3] != 'N')
		return false;
	const uint8_t *strn = scene + sec_off[0];
	if (sec_size[0] < 6u ||
	    xuiz_be32(strn) + 6u != sec_size[0])
		return false;
	uint32_t str_count = xuib_be16(strn + 4);
	/* Pass 1: validate strings, measure new STRN size. */
	uint32_t pos = 6, new_strn = 6;
	uint32_t found = 0;
	for (uint32_t i = 0; i < str_count; i++) {
		uint32_t start = pos;
		while (pos < sec_size[0] && strn[pos])
			pos++;
		if (pos >= sec_size[0])
			return false;
		uint32_t slen = pos - start;
		uint32_t nlen = slen;
		for (uint32_t k = 0; k < 3; k++) {
			uint32_t fl = 0;
			while (from[k][fl])
				fl++;
			bool eq = slen == fl;
			for (uint32_t j = 0; eq && j < fl; j++)
				if (strn[start + j] !=
				    (uint8_t)from[k][j])
					eq = false;
			if (eq) {
				uint32_t tl = 0;
				while (to[k][tl])
					tl++;
				nlen = tl;
				found |= 1u << k;
			}
		}
		new_strn += nlen + 1u;
		pos++;
	}
	if (pos != sec_size[0] || found != 0x7u)
		return false;
	int32_t delta = (int32_t)new_strn - (int32_t)sec_size[0];
	uint32_t new_len = (uint32_t)((int32_t)len + delta);
	if (cap < new_len || new_len > 0xFFFFu)
		return false;
	/* Pass 2: header, rebuilt STRN, rest identical. */
	uint32_t o = 0;
	for (uint32_t i = 0; i < sec_off[0]; i++)
		out[o++] = scene[i];
	for (uint32_t i = 0; i < 6u; i++)
		out[o++] = strn[i];
	pos = 6;
	for (uint32_t i = 0; i < str_count; i++) {
		uint32_t start = pos;
		while (strn[pos])
			pos++;
		uint32_t slen = pos - start;
		const char *rep = NULL;
		for (uint32_t k = 0; k < 3; k++) {
			uint32_t fl = 0;
			while (from[k][fl])
				fl++;
			bool eq = slen == fl;
			for (uint32_t j = 0; eq && j < fl; j++)
				if (strn[start + j] !=
				    (uint8_t)from[k][j])
					eq = false;
			if (eq)
				rep = to[k];
		}
		if (rep) {
			for (uint32_t j = 0; rep[j]; j++)
				out[o++] = (uint8_t)rep[j];
		} else {
			for (uint32_t j = 0; j < slen; j++)
				out[o++] = strn[start + j];
		}
		out[o++] = 0;
		pos++;
	}
	for (uint32_t i = sec_off[0] + sec_size[0]; i < len; i++)
		out[o++] = scene[i];
	if (o != new_len)
		return false;
	xuib_put_be16(out + 0x10, new_len);
	uint32_t off = sec_off[0];
	for (uint32_t s = 0; s < nsec; s++) {
		uint32_t size = s == 0 ? new_strn : sec_size[s];
		xuib_put_be32(out + 0x20 + s * 12u + 4u, off);
		xuib_put_be32(out + 0x20 + s * 12u + 8u, size);
		off += size;
	}
	xuib_put_be32(out + sec_off[0], new_strn - 6u);
	/* Widen + center imgTitle for the whole logo:
	 * VECT[4] (156,70,0) -> (245,64,0), FLOT[13]/[14]
	 * 160/33 -> 360/46. Exact-match refusal. */
	uint32_t vect_off = 0, flot_off = 0;
	for (uint32_t s = 0; s < nsec; s++) {
		const uint8_t *p = scene + 0x20 + s * 12u;
		if (p[0] == 'V' && p[1] == 'E' && p[2] == 'C' &&
		    p[3] == 'T') {
			if (sec_size[s] < 60u)
				return false;
			vect_off = sec_off[s] +
				(s == 0 ? 0u : (uint32_t)delta);
		}
		if (p[0] == 'F' && p[1] == 'L' && p[2] == 'O' &&
		    p[3] == 'T') {
			if (sec_size[s] < 60u)
				return false;
			flot_off = sec_off[s] +
				(s == 0 ? 0u : (uint32_t)delta);
		}
	}
	if (!vect_off || !flot_off)
		return false;
	static const uint8_t icon_pos[12] = {
		0x43,0x1C,0,0, 0x42,0x8C,0,0, 0,0,0,0
	}; /* 156.0f, 70.0f, 0.0f BE */
	for (uint32_t i = 0; i < 12u; i++)
		if (out[vect_off + 48u + i] != icon_pos[i])
			return false;
	if (xuiz_be32(out + flot_off + 52u) != 0x43200000u ||
	    xuiz_be32(out + flot_off + 56u) != 0x42040000u)
		return false; /* FLOT[13]=160, FLOT[14]=33 */
	xuib_put_be32(out + vect_off + 48u, 0x43750000u);
	/* 245.0f BE */
	xuib_put_be32(out + vect_off + 52u, 0x42800000u);
	/* 64.0f BE */
	xuib_put_be32(out + flot_off + 52u, 0x43B40000u);
	/* 360.0f BE */
	xuib_put_be32(out + flot_off + 56u, 0x42380000u);
	/* 46.0f BE */
	*out_len = new_len;
	return true;
}
