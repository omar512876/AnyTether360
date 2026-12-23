// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 Guide row spike: pure logic (see guide.h).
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

AtGuideMode at_guide_parse_mode(const char *buf, uint32_t len,
				bool *valid)
{
	uint32_t b = 0, e = len;
	if (valid)
		*valid = false;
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
	else if (tok_eq(buf, len, "3") || tok_eq(buf, len, "panel"))
		m = AT_GUIDE_PANEL;
	else
		return AT_GUIDE_OFF;
	if (valid)
		*valid = true;
	return m;
}

const char *at_guide_mode_name(AtGuideMode mode)
{
	switch (mode) {
	case AT_GUIDE_PROBE: return "probe";
	case AT_GUIDE_ROW: return "row";
	case AT_GUIDE_PANEL: return "panel";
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
				  (1u << AT_GUIDE_PANEL)))
				return false;
			g.blacklist_mask = v;
			key = K_BLACKLIST;
		} else if (tok_eq(line, eq, "risky")) {
			if (v > (uint32_t)AT_GUIDE_PANEL)
				return false;
			g.risky_mode = v;
			key = K_RISKY;
		} else if (tok_eq(line, eq, "exercised")) {
			if (v & ~((1u << AT_GUIDE_ROW) |
				  (1u << AT_GUIDE_PANEL)))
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

AtGuideBootDecision at_guide_boot_decide(AtGuideGuard *g,
					 AtGuideMode requested)
{
	AtGuideBootDecision d;
	d.effective = requested;
	d.strike_added = false;
	d.strike_exercised = false;
	d.downgraded = false;
	d.safe_mode = false;
	if (g->risky_mode >= (uint32_t)AT_GUIDE_ROW &&
	    g->risky_mode <= (uint32_t)AT_GUIDE_PANEL) {
		/* Previous boot froze/was cut while patched. */
		g->strikes++;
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
		while (d.effective > AT_GUIDE_OFF &&
		       (g->blacklist_mask & (1u << (uint32_t)d.effective)))
			d.effective = (AtGuideMode)((uint32_t)d.effective - 1u);
	}
	d.downgraded = d.effective != requested;
	return d;
}

bool at_guide_guard_begin_risky(AtGuideGuard *g, AtGuideMode mode)
{
	if (mode < AT_GUIDE_ROW || mode > AT_GUIDE_PANEL)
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
	if (mode < AT_GUIDE_ROW || mode > AT_GUIDE_PANEL)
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
	if (!g || mode < AT_GUIDE_ROW || mode > AT_GUIDE_PANEL)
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
	if (mode == AT_GUIDE_PROBE)
		return elapsed_ms >= AT_GUIDE_PROBE_MS;
	if (mode != AT_GUIDE_ROW && mode != AT_GUIDE_PANEL)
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
			if (watch_addrs[w] && word == watch_addrs[w])
				sat_inc(&out->slot_count[w]);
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

static bool proof_valid(const AtGuideImportProof *proof,
			uint32_t target, uint32_t stock,
			uint32_t hud_base, uint32_t hud_size)
{
	if (!proof)
		return false;
	if (proof->ordinal != AT_GUIDE_ORD_MSG_BOX &&
	    proof->ordinal != AT_GUIDE_ORD_UNKNOWN_745 &&
	    proof->ordinal != AT_GUIDE_ORD_WMC_FALLBACK)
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
	 * from a logged Guide-open Media-row hit, set pinned. */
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
