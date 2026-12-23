// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for plugin/src/guide.c (Guide row spike pure layer).
#include <stdio.h>
#include <string.h>
#include "../plugin/src/guide.h"

static int checks, failures;
#define CHECK(cond) do { checks++; if (!(cond)) { \
	failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
} } while (0)
#define CHECK_STR(got, want) do { checks++; \
	if (strcmp((got), (want)) != 0) { failures++; \
		printf("FAIL %s:%d \"%s\" != \"%s\"\n", __FILE__, \
		       __LINE__, (got), (want)); } } while (0)

static AtGuideMode parse(const char *s, bool *valid)
{
	return at_guide_parse_mode(s, (uint32_t)strlen(s), valid);
}

static void test_mode_parse(void)
{
	bool v = false;
	CHECK(parse("1", &v) == AT_GUIDE_PROBE && v);
	CHECK(parse("probe\n", &v) == AT_GUIDE_PROBE && v);
	CHECK(parse(" 2 ", &v) == AT_GUIDE_ROW && v);
	CHECK(parse("ROW", &v) == AT_GUIDE_ROW && v);
	CHECK(parse("3\r\n", &v) == AT_GUIDE_PANEL && v);
	CHECK(parse("Panel", &v) == AT_GUIDE_PANEL && v);
	CHECK(parse("0", &v) == AT_GUIDE_OFF && v);
	CHECK(parse("off", &v) == AT_GUIDE_OFF && v);
	/* Invalid/empty: OFF and not valid (shell logs once). */
	CHECK(parse("", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("  \n", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("4", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("yes", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("2x", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("row panel", &v) == AT_GUIDE_OFF && !v);
	CHECK(at_guide_parse_mode(NULL, 0, &v) == AT_GUIDE_OFF && !v);
	CHECK_STR(at_guide_mode_name(AT_GUIDE_PANEL), "panel");
	CHECK_STR(at_guide_mode_name(AT_GUIDE_OFF), "off");
}

static void test_guard(void)
{
	AtGuideGuard g, g2;
	char buf[256];
	at_guide_guard_init(&g);
	CHECK(g.strikes == 0 && g.blacklist_mask == 0 &&
	      g.risky_mode == 0);
	/* Clean boot: requested mode allowed, no strike. */
	AtGuideBootDecision d = at_guide_boot_decide(&g, AT_GUIDE_PANEL);
	CHECK(d.effective == AT_GUIDE_PANEL && !d.strike_added &&
	      !d.downgraded && !d.safe_mode);
	/* Probe is never risky; row/panel are. */
	CHECK(!at_guide_guard_begin_risky(&g, AT_GUIDE_PROBE));
	CHECK(!at_guide_guard_begin_risky(&g, AT_GUIDE_OFF));
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_PANEL));
	CHECK(g.risky_mode == 3);
	/* Round-trip through the persisted format. */
	uint32_t n = at_guide_guard_serialize(&g, buf, sizeof buf);
	CHECK(n > 0 && n == strlen(buf));
	CHECK(at_guide_guard_parse(buf, n, &g2));
	CHECK(g2.risky_mode == 3 && g2.strikes == 0);
	/* Freeze in panel: strike + panel blacklisted, row and
	 * probe still allowed (downgrade, not full disable). */
	d = at_guide_boot_decide(&g2, AT_GUIDE_PANEL);
	CHECK(d.strike_added && d.downgraded && !d.safe_mode);
	CHECK(d.effective == AT_GUIDE_ROW);
	CHECK(g2.strikes == 1 && g2.risky_mode == 0);
	CHECK(g2.blacklist_mask & (1u << AT_GUIDE_PANEL));
	CHECK(!(g2.blacklist_mask & (1u << AT_GUIDE_ROW)));
	/* Blacklisted mode cannot begin a risky phase. */
	CHECK(!at_guide_guard_begin_risky(&g2, AT_GUIDE_PANEL));
	CHECK(at_guide_guard_begin_risky(&g2, AT_GUIDE_ROW));
	/* Freeze in row: row+panel blacklisted, probe remains. */
	d = at_guide_boot_decide(&g2, AT_GUIDE_PANEL);
	CHECK(d.strike_added && d.effective == AT_GUIDE_OFF);
	CHECK(d.safe_mode); /* second strike */
	CHECK(g2.strikes == 2);
	CHECK((g2.blacklist_mask & (1u << AT_GUIDE_ROW)) &&
	      (g2.blacklist_mask & (1u << AT_GUIDE_PANEL)));
	CHECK(!at_guide_guard_begin_risky(&g2, AT_GUIDE_ROW));
	/* Stable clear resets strikes/risky, keeps blacklist. */
	at_guide_guard_stable_clear(&g2);
	CHECK(g2.strikes == 0 && g2.risky_mode == 0);
	CHECK(g2.blacklist_mask != 0);
	d = at_guide_boot_decide(&g2, AT_GUIDE_PANEL);
	CHECK(d.effective == AT_GUIDE_PROBE && d.downgraded &&
	      !d.safe_mode);
	/* Malformed guard files are rejected, out untouched. */
	at_guide_guard_init(&g);
	g.strikes = 9;
	CHECK(!at_guide_guard_parse("strikes=1\nend=1\n", 14, &g));
	CHECK(g.strikes == 9);
	CHECK(!at_guide_guard_parse(
		"anytether_guide_guard=1\nrisky=7\nend=1\n", 38, &g));
	CHECK(!at_guide_guard_parse(
		"anytether_guide_guard=1\nstrikes=x\nend=1\n", 40, &g));
	CHECK(!at_guide_guard_parse(
		"anytether_guide_guard=2\nend=1\n", 30, &g));
	/* Torn write (no end sentinel) rejected. */
	n = at_guide_guard_serialize(&g2, buf, sizeof buf);
	CHECK(!at_guide_guard_parse(buf, n - 6, &g));
	/* Unknown keys rejected (fail-closed, P1). */
	const char *future =
		"anytether_guide_guard=1\nstrikes=1\nblacklist=8\n"
		"risky=0\nexercised=0\nfuture=5\nend=1\n";
	CHECK(!at_guide_guard_parse(future, (uint32_t)strlen(future),
				    &g));
	/* Tiny buffer: serialize fails cleanly. */
	CHECK(at_guide_guard_serialize(&g, buf, 8) == 0);
}

static void test_install_due(void)
{
	/* Probe: read-only at 60 s, title irrelevant. */
	CHECK(!at_guide_install_due(AT_GUIDE_PROBE, 59999, 0, false));
	CHECK(at_guide_install_due(AT_GUIDE_PROBE, 60000, 0, false));
	/* Row/panel: settle + title seen + stable, no cap
	 * override (never patch during a transition). */
	CHECK(!at_guide_install_due(AT_GUIDE_ROW, 29999, 60000, true));
	CHECK(!at_guide_install_due(AT_GUIDE_ROW, 30000, 9999, true));
	CHECK(!at_guide_install_due(AT_GUIDE_ROW, 300000, 60000,
				    false));
	CHECK(at_guide_install_due(AT_GUIDE_ROW, 30000, 10000, true));
	CHECK(at_guide_install_due(AT_GUIDE_PANEL, 45000, 10000,
				   true));
	CHECK(!at_guide_install_due(AT_GUIDE_OFF, 999999, 999999,
				    true));
	/* No-image probe retries are bounded. */
	CHECK(!at_guide_probe_should_retry(0));
	CHECK(at_guide_probe_should_retry(1));
	CHECK(at_guide_probe_should_retry(
		AT_GUIDE_PROBE_MAX_ATTEMPTS - 1));
	CHECK(!at_guide_probe_should_retry(
		AT_GUIDE_PROBE_MAX_ATTEMPTS));
	CHECK(!at_guide_probe_should_retry(9999));
}

/* Build one import thunk at words[i] targeting addr. */
static void put_thunk(uint32_t *words, uint32_t i, uint32_t addr)
{
	words[i] = 0x3D600000u | (addr >> 16);
	words[i + 1] = 0x616B0000u | (addr & 0xFFFFu);
	words[i + 2] = 0x7D6903A6u;
	words[i + 3] = 0x4E800420u;
}

static void test_scan(void)
{
	/* Fake hud image: stock 714 thunk, stock 421 thunk,
	 * another xam thunk, a foreign (PeerSlop) thunk, a
	 * 714 slot pointer, noise. */
	static uint32_t img[64];
	memset(img, 0, sizeof img);
	const uint32_t xam = 0x82000000u, xam_size = 0x100000u;
	const uint32_t a714 = xam + 0x1000, a745 = xam + 0x2000,
		       a421 = xam + 0x3000;
	put_thunk(img, 4, a714);
	put_thunk(img, 12, a421);
	put_thunk(img, 20, xam + 0x9000); /* other xam import */
	put_thunk(img, 28, 0x91000000u);  /* foreign hook */
	img[40] = a714;			  /* import slot */
	img[41] = a745;			  /* slot, no thunk */
	img[42] = 0x3D600000u;		  /* partial pattern */
	uint32_t watch[3] = { a714, a745, a421 };
	AtGuideScan s;
	at_guide_scan_image(img, 64, watch, 0x913E0000u, 0x80000u, xam, xam_size, &s);
	CHECK(s.thunk_total == 4);
	CHECK(s.site_count[0] == 1 && s.sites[0][0].offset == 16 &&
	      s.sites[0][0].target == a714);
	CHECK(s.site_count[1] == 0); /* 745: slot only, no thunk */
	CHECK(s.site_count[2] == 1 && s.sites[2][0].offset == 48);
	CHECK(s.slot_count[0] == 1 && s.slot_count[1] == 1 &&
	      s.slot_count[2] == 0);
	CHECK(s.xam_thunk_total == 1);
	CHECK(s.foreign_total == 1 && s.foreign_count == 1 &&
	      s.foreign[0].target == 0x91000000u &&
	      s.foreign[0].offset == 112);
	/* Unresolved watch address never matches. */
	watch[0] = 0;
	at_guide_scan_image(img, 64, watch, 0x913E0000u, 0x80000u, xam, xam_size, &s);
	CHECK(s.site_count[0] == 0 && s.slot_count[0] == 0);
	CHECK(s.foreign_total == 1); /* 714 thunk now unattributed
					but still inside xam... */
	CHECK(s.xam_thunk_total == 2); /* ...so counted xam-ish */
	/* Overflow: more stock sites than we will patch. */
	static uint32_t many[64];
	memset(many, 0, sizeof many);
	for (uint32_t i = 0; i < 6; i++)
		put_thunk(many, i * 8, a714);
	watch[0] = a714;
	at_guide_scan_image(many, 64, watch, 0x913E0000u, 0x80000u, xam, xam_size, &s);
	CHECK(s.site_count[0] == AT_GUIDE_MAX_SITES);
	CHECK(s.site_overflow[0] == 2);
	/* Empty image. */
	at_guide_scan_image(img, 0, watch, 0x913E0000u, 0x80000u, xam, xam_size, &s);
	CHECK(s.thunk_total == 0 && s.foreign_total == 0);
}

static void test_chain(void)
{
	const uint32_t hud = 0x913E0000u, hud_size = 0x80000u;
	const uint32_t xam = 0x82000000u, xam_size = 0x100000u;
	const uint32_t stock = xam + 0x1000;
	AtGuideRefuseReason r = AT_GUIDE_REFUSE_NONE;
	CHECK(at_guide_chain_decide(stock, stock, hud, hud_size,
				    xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_STOCK);
	CHECK(r == AT_GUIDE_REFUSE_NONE);
	/* PeerSlop-style foreign target without import proof:
	 * refuse, never chain a plausible pointer (P0-2). */
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_FOREIGN_UNPROVEN);
	CHECK(at_guide_chain_decide(0, stock, hud, hud_size, xam,
				    xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_NULL);
	CHECK(at_guide_chain_decide(stock + 2, stock, hud, hud_size,
				    xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_UNALIGNED);
	CHECK(at_guide_chain_decide(hud + 0x4000, stock, hud,
				    hud_size, xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_HUD_INTERNAL);
	CHECK(at_guide_chain_decide(xam + 0x2000, stock, hud,
				    hud_size, xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_XAM_OTHER);
	CHECK(at_guide_chain_decide(AT_GUIDE_OWN_BASE + 0x1000,
				    stock, hud, hud_size, xam,
				    xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_SELF);
	CHECK(at_guide_chain_decide(0x00010000u, stock, hud,
				    hud_size, xam, xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE);
	CHECK(r == AT_GUIDE_REFUSE_IMPLAUSIBLE);
	CHECK_STR(at_guide_refuse_name(AT_GUIDE_REFUSE_XAM_OTHER),
		  "xam-other-ordinal");
}

static void test_suppress_policy(void)
{
	AtGuideSuppressContext ctx;
	AtGuideSuppressReason rr;
	memset(&ctx, 0, sizeof ctx);
	ctx.mode = AT_GUIDE_PANEL;
	ctx.ordinal = 421;
	ctx.guide_ui_active = true;
	ctx.caller = 0x913E5000u;
	ctx.args[0] = 7;
	ctx.signature = at_guide_default_signature();
	/* Unpinned signature: panel mode must NOT suppress,
	 * even Guide-open (P0-3). Log + chain. */
	CHECK(!at_guide_default_signature()->pinned);
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_UNPINNED);
	/* Pinned signature: exact caller range + args + Guide
	 * open suppresses; every deviation chains. */
	AtGuideSignature sig;
	memset(&sig, 0, sizeof sig);
	sig.pinned = true;
	sig.caller_lo = 0x913E4000u;
	sig.caller_hi = 0x913E6000u;
	sig.arg_mask = 1u << 0;
	sig.arg_values[0] = 7;
	ctx.signature = &sig;
	/* P1 readiness: pinned but overlay/input not ready
	 * must chain, never suppress into an invisible or
	 * double-act panel. */
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NO_OVERLAY);
	ctx.overlay_ready = true;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NO_INPUT);
	ctx.input_ready = true;
	CHECK(at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_YES);
	ctx.guide_ui_active = false;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_GUIDE_CLOSED);
	ctx.guide_ui_active = true;
	ctx.caller = 0x82000000u; /* title caller */
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_CALLER_MISMATCH);
	ctx.caller = 0x913E5000u;
	ctx.args[0] = 8;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_ARGS_MISMATCH);
	ctx.args[0] = 7;
	ctx.mode = AT_GUIDE_ROW;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NOT_PANEL);
	ctx.mode = AT_GUIDE_PANEL;
	ctx.ordinal = 714;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NOT_421);
	ctx.ordinal = 745;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	/* Stack args are first-class discriminators: 714's
	 * 9th arg (overlapped) is args[8]; a pinned mask on
	 * it must match/mismatch like any register arg. */
	ctx.ordinal = 421;
	sig.arg_mask = 1u << 8;
	sig.arg_values[8] = 0xDEAD0009u;
	ctx.args[8] = 0xDEAD0009u;
	CHECK(at_guide_suppress_decide(&ctx, &rr));
	ctx.args[8] = 0;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_ARGS_MISMATCH);
	CHECK(AT_GUIDE_ARG_COUNT >= 9u);
	CHECK(!at_guide_suppress_decide(NULL, &rr));
	CHECK_STR(at_guide_suppress_reason_name(
			  AT_GUIDE_SUPPRESS_UNPINNED),
		  "signature-unpinned");
}

static AtStatusSnapshot snap_online_fwd(void)
{
	AtStatusSnapshot s;
	memset(&s, 0, sizeof s);
	s.state = AT_STATUS_ONLINE;
	strcpy(s.phone_name, "Samsung phone");
	s.plugin_ip = (10u << 24) | (109u << 16) | (117u << 8) | 24u;
	s.title_phone_ip = (10u << 24) | (109u << 16) | (117u << 8) | 11u;
	s.gateway = (10u << 24) | (109u << 16) | (117u << 8) | 1u;
	s.ping_gw_ms = 3;
	s.down_bps = 12400000;
	s.up_bps = 1200000;
	s.forwarding_enabled = true;
	s.forwarding_active = true;
	s.stage = 3;
	return s;
}

static void test_panel_nav(void)
{
	AtGuidePanel p;
	AtStatusSnapshot s = snap_online_fwd();
	at_guide_panel_init(&p);
	/* Input only while open. */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_A, &s, false) ==
	      AT_GUIDE_ACT_NONE);
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, &s, false) ==
	      AT_GUIDE_ACT_NONE);
	CHECK(p.page == AT_GUIDE_PANEL_CLOSED);
	at_guide_panel_open(&p);
	CHECK(p.page == AT_GUIDE_PANEL_MAIN && p.selected == 0 &&
	      p.opens == 1);
	/* Navigation wraps. */
	at_guide_panel_button(&p, AT_GUIDE_BTN_UP, &s, false);
	CHECK(p.selected == AT_UI_MENU_COUNT - 1);
	at_guide_panel_button(&p, AT_GUIDE_BTN_DOWN, &s, false);
	CHECK(p.selected == 0);
	/* A on reconnect row. */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_A, &s, false) ==
	      AT_GUIDE_ACT_RECONNECT);
	CHECK(p.page == AT_GUIDE_PANEL_MAIN);
	/* Y -> details, B -> main, A on details row -> manager
	 * action + details page, B -> main. */
	at_guide_panel_button(&p, AT_GUIDE_BTN_Y, &s, false);
	CHECK(p.page == AT_GUIDE_PANEL_DETAILS);
	at_guide_panel_button(&p, AT_GUIDE_BTN_B, &s, false);
	CHECK(p.page == AT_GUIDE_PANEL_MAIN);
	p.selected = 1;
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_A, &s, false) ==
	      AT_GUIDE_ACT_LAUNCH_MANAGER);
	CHECK(p.page == AT_GUIDE_PANEL_DETAILS);
	at_guide_panel_button(&p, AT_GUIDE_BTN_B, &s, false);
	/* X toggles from snapshot truth. */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, &s, false) ==
	      AT_GUIDE_ACT_FORWARDING_OFF);
	s.forwarding_enabled = false;
	s.forwarding_active = false; /* auto-reverted latch */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, &s, false) ==
	      AT_GUIDE_ACT_FORWARDING_ON);
	/* Stale snapshot: X does nothing rather than guess. */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, &s, true) ==
	      AT_GUIDE_ACT_NONE);
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, NULL,
				    false) == AT_GUIDE_ACT_NONE);
	/* B on main closes. */
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_B, &s, false) ==
	      AT_GUIDE_ACT_CLOSE);
	CHECK(p.page == AT_GUIDE_PANEL_CLOSED &&
	      p.last_close == AT_GUIDE_CLOSE_BUTTON && p.closes == 1);
	/* Phone unplug / title switch close safely from any page. */
	at_guide_panel_open(&p);
	at_guide_panel_button(&p, AT_GUIDE_BTN_Y, &s, false);
	CHECK(at_guide_panel_guard(&p, false, false) ==
	      AT_GUIDE_ACT_CLOSE);
	CHECK(p.last_close == AT_GUIDE_CLOSE_PHONE_GONE);
	at_guide_panel_open(&p);
	CHECK(at_guide_panel_guard(&p, true, true) ==
	      AT_GUIDE_ACT_CLOSE);
	CHECK(p.last_close == AT_GUIDE_CLOSE_TITLE);
	CHECK(at_guide_panel_guard(&p, true, true) ==
	      AT_GUIDE_ACT_NONE); /* already closed */
	/* Instant disable close is idempotent. */
	at_guide_panel_open(&p);
	CHECK(at_guide_panel_close(&p, AT_GUIDE_CLOSE_DISABLED) ==
	      AT_GUIDE_ACT_CLOSE);
	CHECK(at_guide_panel_close(&p, AT_GUIDE_CLOSE_DISABLED) ==
	      AT_GUIDE_ACT_NONE);
	/* Action -> command mapping. */
	CHECK(at_guide_action_command(AT_GUIDE_ACT_RECONNECT) ==
	      AT_STATUS_CMD_RECONNECT);
	CHECK(at_guide_action_command(AT_GUIDE_ACT_FORWARDING_OFF) ==
	      AT_STATUS_CMD_FORWARDING_OFF);
	CHECK(at_guide_action_command(AT_GUIDE_ACT_LAUNCH_MANAGER) ==
	      AT_STATUS_CMD_NONE);
	CHECK(at_guide_action_command(AT_GUIDE_ACT_CLOSE) ==
	      AT_STATUS_CMD_NONE);
}

static bool draw_has_text(const AtGuideDrawCmd *cmds, uint32_t n,
			  const char *needle)
{
	for (uint32_t i = 0; i < n; i++)
		if (cmds[i].kind == AT_GUIDE_DRAW_TEXT &&
		    strstr(cmds[i].text, needle))
			return true;
	return false;
}
static bool draw_has_rect(const AtGuideDrawCmd *cmds, uint32_t n,
			  uint32_t color)
{
	for (uint32_t i = 0; i < n; i++)
		if (cmds[i].kind == AT_GUIDE_DRAW_RECT &&
		    cmds[i].color == color)
			return true;
	return false;
}

static void test_draw(void)
{
	AtGuidePanel p;
	AtGuideDrawCmd cmds[AT_GUIDE_DRAW_MAX];
	AtStatusSnapshot s = snap_online_fwd();
	at_guide_panel_init(&p);
	/* Closed panel draws nothing. */
	CHECK(at_guide_build_draw(&p, &s, false, NULL, cmds,
				  AT_GUIDE_DRAW_MAX) == 0);
	at_guide_panel_open(&p);
	uint32_t n = at_guide_build_draw(&p, &s, false, NULL, cmds,
					 AT_GUIDE_DRAW_MAX);
	CHECK(n > 10 && n <= AT_GUIDE_DRAW_MAX);
	/* Approved Metro: white panel, green tile/selection,
	 * grey rows, lowercase title, A/B/Y/X footer. */
	CHECK(draw_has_rect(cmds, n, AT_UI_WHITE));
	CHECK(draw_has_rect(cmds, n, AT_UI_GREEN));
	CHECK(draw_has_rect(cmds, n, AT_UI_GREY_ROW));
	CHECK(AT_UI_GREEN == 0xFF76BC21u);
	CHECK(draw_has_text(cmds, n, "anytether360"));
	CHECK(draw_has_text(cmds, n, "ONLINE"));
	CHECK(draw_has_text(cmds, n, "Samsung phone"));
	CHECK(draw_has_text(cmds, n, "download"));
	CHECK(draw_has_text(cmds, n, "upload"));
	CHECK(draw_has_text(cmds, n, "forwarding active"));
	CHECK(draw_has_text(cmds, n, "A select"));
	CHECK(draw_has_text(cmds, n, "X turn off"));
	/* All commands inside the 1280x720 space. */
	for (uint32_t i = 0; i < n; i++) {
		CHECK(cmds[i].x < AT_GUIDE_DRAW_W);
		CHECK(cmds[i].y < AT_GUIDE_DRAW_H);
		if (cmds[i].kind == AT_GUIDE_DRAW_RECT) {
			CHECK(cmds[i].x + cmds[i].w <= AT_GUIDE_DRAW_W);
			CHECK(cmds[i].y + cmds[i].h <= AT_GUIDE_DRAW_H);
		}
	}
	/* After auto-revert: phone ONLINE but forwarding honest,
	 * never stale ONLINE forwarding. */
	s.forwarding_active = false;
	s.forwarding_enabled = false;
	n = at_guide_build_draw(&p, &s, false,
				"turn on rejected - replug the phone",
				cmds, AT_GUIDE_DRAW_MAX);
	CHECK(draw_has_text(cmds, n, "forwarding off"));
	CHECK(!draw_has_text(cmds, n, "forwarding active"));
	CHECK(draw_has_text(cmds, n, "X turn on"));
	CHECK(draw_has_text(cmds, n, "rejected"));
	/* Enabled but not active (revert window) reads as such. */
	s.forwarding_enabled = true;
	n = at_guide_build_draw(&p, &s, false, NULL, cmds,
				AT_GUIDE_DRAW_MAX);
	CHECK(draw_has_text(cmds, n, "forwarding not active"));
	/* Stale snapshot renders STALE, not ONLINE. */
	n = at_guide_build_draw(&p, &s, true, NULL, cmds,
				AT_GUIDE_DRAW_MAX);
	CHECK(draw_has_text(cmds, n, "STALE"));
	CHECK(draw_has_text(cmds, n, "status stale"));
	/* No snapshot at all still renders a panel. */
	n = at_guide_build_draw(&p, NULL, true, NULL, cmds,
				AT_GUIDE_DRAW_MAX);
	CHECK(n > 5);
	CHECK(draw_has_text(cmds, n, "anytether360"));
	/* Details page. */
	at_guide_panel_button(&p, AT_GUIDE_BTN_Y, &s, false);
	n = at_guide_build_draw(&p, &s, false, NULL, cmds,
				AT_GUIDE_DRAW_MAX);
	CHECK(draw_has_text(cmds, n, "connection details"));
	CHECK(draw_has_text(cmds, n, "B  back"));
	/* Cap is honoured. */
	at_guide_panel_open(&p);
	CHECK(at_guide_build_draw(&p, &s, false, NULL, cmds, 3) == 3);
}

static void test_guard_strict_and_exercised(void)
{
	AtGuideGuard g, g2;
	char buf[256];
	const char *bad[] = {
		/* header+end only: missing keys (torn) */
		"anytether_guide_guard=1\nend=1\n",
		/* duplicate key, last-wins blacklist erase */
		"anytether_guide_guard=1\nstrikes=0\nblacklist=12\n"
		"blacklist=0\nrisky=0\nexercised=0\nend=1\n",
		/* trailing content after end */
		"anytether_guide_guard=1\nstrikes=0\nblacklist=0\n"
		"risky=0\nexercised=0\nend=1\nstrikes=0\n",
		/* legacy file without exercised */
		"anytether_guide_guard=1\nstrikes=0\nblacklist=0\n"
		"risky=0\nend=1\n",
		/* out-of-range masks */
		"anytether_guide_guard=1\nstrikes=0\nblacklist=16\n"
		"risky=0\nexercised=0\nend=1\n",
		"anytether_guide_guard=1\nstrikes=100\nblacklist=0\n"
		"risky=0\nexercised=0\nend=1\n",
		"",
	};
	for (uint32_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		at_guide_guard_init(&g);
		g.strikes = 9;
		CHECK(!at_guide_guard_parse(bad[i],
					    (uint32_t)strlen(bad[i]),
					    &g));
		CHECK(g.strikes == 9); /* untouched */
	}
	/* Exercised round-trip + clear gate (P0-1). */
	at_guide_guard_init(&g);
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_ROW));
	CHECK(!at_guide_guard_clear_due(&g, AT_GUIDE_ROW,
					3600000, 3600000));
	uint32_t n = at_guide_guard_serialize(&g, buf, sizeof buf);
	CHECK(at_guide_guard_parse(buf, n, &g2));
	CHECK(g2.risky_mode == AT_GUIDE_ROW && g2.exercised_mask == 0);
	CHECK(at_guide_guard_mark_exercised(&g, AT_GUIDE_ROW));
	CHECK(!at_guide_guard_mark_exercised(&g, AT_GUIDE_ROW));
	CHECK(!at_guide_guard_mark_exercised(&g, AT_GUIDE_PANEL));
	n = at_guide_guard_serialize(&g, buf, sizeof buf);
	CHECK(at_guide_guard_parse(buf, n, &g2));
	CHECK(g2.exercised_mask == (1u << AT_GUIDE_ROW));
	/* Stable both clocks required. */
	CHECK(!at_guide_guard_clear_due(&g, AT_GUIDE_ROW, 59999,
					60000));
	CHECK(!at_guide_guard_clear_due(&g, AT_GUIDE_ROW, 60000,
					9999));
	CHECK(at_guide_guard_clear_due(&g, AT_GUIDE_ROW, 60000,
				       10000));
	CHECK(!at_guide_guard_clear_due(&g, AT_GUIDE_PANEL, 60000,
					10000));
	/* Freeze after exercised still strikes, discriminated. */
	AtGuideBootDecision d = at_guide_boot_decide(&g, AT_GUIDE_ROW);
	CHECK(d.strike_added && d.strike_exercised);
	CHECK(g.exercised_mask == 0 && g.risky_mode == 0);
	/* Begin-risky clears a previous exercised bit. */
	at_guide_guard_init(&g);
	g.exercised_mask = 1u << AT_GUIDE_PANEL;
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_PANEL));
	CHECK(g.exercised_mask == 0);
	/* Multi-dir merge: blacklist OR, strikes/risky max,
	 * exercised AND. */
	AtGuideGuard a, b;
	at_guide_guard_init(&a);
	at_guide_guard_init(&b);
	a.blacklist_mask = 1u << AT_GUIDE_PANEL;
	a.strikes = 1;
	a.exercised_mask = (1u << AT_GUIDE_ROW) |
			   (1u << AT_GUIDE_PANEL);
	b.blacklist_mask = 1u << AT_GUIDE_ROW;
	b.risky_mode = AT_GUIDE_ROW;
	b.exercised_mask = 1u << AT_GUIDE_ROW;
	at_guide_guard_merge(&a, &b);
	CHECK(a.blacklist_mask ==
	      ((1u << AT_GUIDE_ROW) | (1u << AT_GUIDE_PANEL)));
	CHECK(a.strikes == 1 && a.risky_mode == AT_GUIDE_ROW);
	CHECK(a.exercised_mask == (1u << AT_GUIDE_ROW));
}

static void test_chain_proof(void)
{
	const uint32_t hud = 0x913E0000u, hud_size = 0x80000u;
	const uint32_t xam = 0x81600000u, xam_size = 0x100000u;
	const uint32_t stock = xam + 0x1000;
	AtGuideRefuseReason r;
	/* stock=0 / unknown sizes / stock outside xam refuse,
	 * even for a stock-shaped target. */
	CHECK(at_guide_chain_decide(stock, 0, hud, hud_size, xam,
				    xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE && r == AT_GUIDE_REFUSE_NO_STOCK);
	CHECK(at_guide_chain_decide(stock, stock, hud, 0, xam,
				    xam_size, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE && r == AT_GUIDE_REFUSE_NO_IMAGE);
	CHECK(at_guide_chain_decide(stock, stock, hud, hud_size,
				    xam, 0, NULL, &r) ==
	      AT_GUIDE_CHAIN_REFUSE && r == AT_GUIDE_REFUSE_NO_IMAGE);
	CHECK(at_guide_chain_decide(0x82001000u, 0x82001000u, hud,
				    hud_size, xam, xam_size, NULL,
				    &r) == AT_GUIDE_CHAIN_REFUSE &&
	      r == AT_GUIDE_REFUSE_STOCK_OUTSIDE_XAM);
	/* Kernel/title targets never foreign, proof or not. */
	AtGuideImportProof proof;
	memset(&proof, 0, sizeof proof);
	proof.ordinal = 421;
	proof.thunk_site = hud + 0x4000;
	proof.slot_addr = hud + 0x8000;
	proof.stock = stock;
	proof.target = AT_GUIDE_VDSWAP_ADDR;
	proof.slot_value = AT_GUIDE_VDSWAP_ADDR;
	CHECK(at_guide_chain_decide(AT_GUIDE_VDSWAP_ADDR, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_REFUSE &&
	      r == AT_GUIDE_REFUSE_IMPLAUSIBLE);
	proof.target = 0x82000000u;
	proof.slot_value = 0x82000000u;
	CHECK(at_guide_chain_decide(0x82000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_REFUSE);
	/* Consistent import proof -> FOREIGN; any inconsistency
	 * -> refuse. */
	proof.target = 0x91000000u;
	proof.slot_value = 0x91000000u;
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_FOREIGN);
	proof.slot_value = stock; /* slot disagrees */
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_REFUSE &&
	      r == AT_GUIDE_REFUSE_FOREIGN_UNPROVEN);
	proof.slot_value = 0x91000000u;
	proof.ordinal = 999;
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_REFUSE);
	proof.ordinal = 421;
	proof.slot_addr = 0x82000000u; /* slot outside hud */
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_REFUSE);
}

static void test_scan_kernel_and_overflow(void)
{
	static uint32_t img[32];
	memset(img, 0, sizeof img);
	put_thunk(img, 0, AT_GUIDE_VDSWAP_ADDR); /* kernel import */
	put_thunk(img, 8, 0x913E4000u);		 /* hud-internal */
	put_thunk(img, 16, 0x91000000u);	 /* foreign */
	uint32_t watch[3] = { 0x81700000u, 0, 0 };
	AtGuideScan sc;
	at_guide_scan_image(img, 32, watch, 0x913E0000u, 0x80000u,
			    0x81600000u, 0x100000u, &sc);
	CHECK(sc.kernel_thunk_total == 1);
	CHECK(sc.hud_thunk_total == 1);
	CHECK(sc.foreign_total == 1);
	CHECK(!at_guide_scan_patchable(&sc, 0));
	CHECK(!at_guide_scan_patchable(&sc, 99));
	CHECK(!at_guide_scan_patchable(NULL, 0));
	sc.site_count[0] = 1;
	CHECK(at_guide_scan_patchable(&sc, 0));
	sc.site_overflow[0] = 1; /* overflow refuses */
	CHECK(!at_guide_scan_patchable(&sc, 0));
}

static void test_panel_tick_input_ring_queue(void)
{
	AtGuidePanel p;
	at_guide_panel_init(&p);
	at_guide_panel_open_at(&p, 1000);
	/* Guide-close: only after Guide was seen active. */
	CHECK(at_guide_panel_tick(&p, 2000, true, false, false) ==
	      AT_GUIDE_ACT_NONE);
	CHECK(at_guide_panel_tick(&p, 3000, true, false, true) ==
	      AT_GUIDE_ACT_NONE);
	CHECK(at_guide_panel_tick(&p, 4000, true, false, false) ==
	      AT_GUIDE_ACT_CLOSE);
	CHECK(p.last_close == AT_GUIDE_CLOSE_GUIDE);
	/* Inactivity timeout, activity resets it, wrap-safe. */
	at_guide_panel_open_at(&p, 0xFFFFF000u);
	CHECK(at_guide_panel_tick(&p, 0xFFFFF000u + 59999u, true,
				  false, true) == AT_GUIDE_ACT_NONE);
	AtStatusSnapshot snap = snap_online_fwd();
	at_guide_panel_button_at(&p, AT_GUIDE_BTN_DOWN, &snap,
				 false, 0xFFFFF000u + 50000u);
	CHECK(at_guide_panel_tick(&p, 0xFFFFF000u + 109999u, true,
				  false, true) == AT_GUIDE_ACT_NONE);
	CHECK(at_guide_panel_tick(&p, 0xFFFFF000u + 110000u, true,
				  false, true) == AT_GUIDE_ACT_CLOSE);
	CHECK(p.last_close == AT_GUIDE_CLOSE_TIMEOUT);
	/* Swallow mask: open DPad/A/B/Y/X only. */
	uint16_t all = 0xFFFFu;
	uint16_t m = at_guide_input_swallow_mask(true, all);
	CHECK(m == AT_GUIDE_PAD_SWALLOW_MASK);
	CHECK(!(m & AT_GUIDE_PAD_GUIDE));
	CHECK(!(m & AT_GUIDE_PAD_START));
	CHECK(!(m & AT_GUIDE_PAD_LEFT_SHOULDER));
	CHECK(at_guide_input_swallow_mask(false, all) == 0);
	/* Edge seeding + pad index. */
	AtGuideInputEdges e;
	memset(&e, 0, sizeof e);
	CHECK(at_guide_input_edges(&e, 0, AT_GUIDE_PAD_A) == 0);
	CHECK(at_guide_input_edges(&e, 0, AT_GUIDE_PAD_A) == 0);
	CHECK(at_guide_input_edges(&e, 0, 0) == 0);
	CHECK(at_guide_input_edges(&e, 0, AT_GUIDE_PAD_B) ==
	      AT_GUIDE_PAD_B);
	/* Pad switch reseeds: held A on pad 1 leaks nothing. */
	CHECK(at_guide_input_edges(&e, 1, AT_GUIDE_PAD_A) == 0);
	CHECK(at_guide_input_edges(&e, 1, AT_GUIDE_PAD_A |
					 AT_GUIDE_PAD_X) ==
	      AT_GUIDE_PAD_X);
	at_guide_input_seed(&e, 1, AT_GUIDE_PAD_X);
	CHECK(at_guide_input_edges(&e, 1, AT_GUIDE_PAD_X) == 0);
	/* Hit ring: order, args, burst drop counting. */
	AtGuideHitRing ring;
	at_guide_hit_ring_init(&ring);
	AtGuideHit hit, out;
	memset(&hit, 0, sizeof hit);
	hit.ordinal = 421;
	hit.caller = 0x913E5000u;
	hit.args[0] = 42;
	hit.args[8] = 0xDEAD0009u; /* stack arg survives ring */
	hit.args[11] = 0xDEAD0012u;
	at_guide_hit_ring_push(&ring, &hit);
	CHECK(at_guide_hit_ring_pop(&ring, &out));
	CHECK(out.ordinal == 421 && out.args[0] == 42 &&
	      out.args[8] == 0xDEAD0009u &&
	      out.args[11] == 0xDEAD0012u &&
	      out.caller == 0x913E5000u);
	CHECK(!at_guide_hit_ring_pop(&ring, &out));
	for (uint32_t i = 0; i < AT_GUIDE_HIT_RING_SIZE + 4; i++) {
		hit.args[0] = i;
		at_guide_hit_ring_push(&ring, &hit);
	}
	CHECK(at_guide_hit_ring_pop(&ring, &out));
	CHECK(ring.dropped == 4);
	CHECK(out.args[0] == 4); /* oldest surviving */
	/* Action queue: FIFO, NONE rejected, overflow counted. */
	AtGuideActionQueue q;
	at_guide_action_queue_init(&q);
	AtGuidePanelAction act;
	CHECK(!at_guide_action_queue_push(&q, AT_GUIDE_ACT_NONE));
	CHECK(at_guide_action_queue_push(&q, AT_GUIDE_ACT_RECONNECT));
	CHECK(at_guide_action_queue_push(&q, AT_GUIDE_ACT_CLOSE));
	CHECK(at_guide_action_queue_pop(&q, &act) &&
	      act == AT_GUIDE_ACT_RECONNECT);
	CHECK(at_guide_action_queue_pop(&q, &act) &&
	      act == AT_GUIDE_ACT_CLOSE);
	CHECK(!at_guide_action_queue_pop(&q, &act));
	for (uint32_t i = 0; i < AT_GUIDE_ACTION_QUEUE_SIZE + 2; i++)
		at_guide_action_queue_push(&q, AT_GUIDE_ACT_RECONNECT);
	CHECK(q.dropped == 2);
	/* X shortcut obeys menu enable gate (stage 0). */
	at_guide_panel_open(&p);
	snap.stage = 0;
	snap.forwarding_enabled = false;
	CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X, &snap,
				    false) == AT_GUIDE_ACT_NONE);
}

static void test_draw_wrap_notice(void)
{
	AtGuidePanel p;
	AtGuideDrawCmd cmds[AT_GUIDE_DRAW_MAX];
	AtStatusSnapshot s = snap_online_fwd();
	s.state = AT_STATUS_TETHERING_OFF; /* long wizard */
	at_guide_panel_init(&p);
	at_guide_panel_open(&p);
	uint32_t n = at_guide_build_draw(&p, &s, false,
					 "turn on rejected - reboot",
					 cmds, AT_GUIDE_DRAW_MAX);
	uint32_t notice_y = 0, footer_y = 0, wizard_lines = 0;
	for (uint32_t i = 0; i < n; i++) {
		if (cmds[i].kind != AT_GUIDE_DRAW_TEXT)
			continue;
		if (strstr(cmds[i].text, "rejected"))
			notice_y = cmds[i].y;
		if (strstr(cmds[i].text, "A select"))
			footer_y = cmds[i].y;
		if (cmds[i].y == 116 || cmds[i].y == 140)
			wizard_lines++;
		CHECK(cmds[i].y < AT_GUIDE_DRAW_H);
	}
	CHECK(notice_y && footer_y && notice_y + 24 <= footer_y);
	CHECK(wizard_lines == 2); /* wrapped, not one long line */
}


static void test_p1_gates(void)
{
	AtGuideSuppressReason rr;
	uint32_t w = 0;
	/* Branch word: hud thunk -> plugin hook, both ways,
	 * exact +/-32 MiB edges, refusal beyond/unaligned. */
	CHECK(at_guide_branch_word(0x913E1000u, 0x91581000u, &w));
	CHECK(w == (0x48000000u | 0x1A0000u));
	CHECK(at_guide_branch_word(0x91581000u, 0x913E1000u, &w));
	CHECK(w == (0x48000000u | (0x03E60000u)));
	CHECK(at_guide_branch_word(0x90000000u, 0x91FFFFFCu, &w));
	CHECK(at_guide_branch_word(0x92000000u, 0x90000000u, &w));
	CHECK(!at_guide_branch_word(0x90000000u, 0x92000000u, &w));
	CHECK(!at_guide_branch_word(0x92000004u, 0x90000000u, &w));
	CHECK(!at_guide_branch_word(0x913E1000u, 0x913E1000u, &w));
	CHECK(!at_guide_branch_word(0x913E1002u, 0x91581000u, &w));
	CHECK(!at_guide_branch_word(0x913E1000u, 0x91581002u, &w));
	CHECK(!at_guide_branch_word(0x913E1000u, 0, &w));
	CHECK(!at_guide_branch_word(0x913E1000u, 0x91581000u, NULL));
	/* Panel-open gate mirrors suppress readiness. */
	CHECK(at_guide_panel_open_gate(AT_GUIDE_PANEL, true, true,
				       true, true, &rr));
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_PANEL, true, true,
					false, true, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NO_OVERLAY);
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_PANEL, true, true,
					true, false, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NO_INPUT);
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_ROW, true, true,
					true, true, &rr));
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_PANEL, false, true,
					true, true, &rr));
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_PANEL, true, false,
					true, true, &rr));
	/* Downgraded boot: flag still says panel (requested),
	 * effective row; unchanged flag must stay valid. */
	CHECK(at_guide_flag_unchanged(AT_GUIDE_PANEL,
				      AT_GUIDE_PANEL, true));
	CHECK(!at_guide_flag_unchanged(AT_GUIDE_PANEL,
				       AT_GUIDE_ROW, true));
	CHECK(!at_guide_flag_unchanged(AT_GUIDE_PANEL,
				       AT_GUIDE_PANEL, false));
	CHECK(!at_guide_flag_unchanged(AT_GUIDE_OFF,
				       AT_GUIDE_OFF, true));
	/* Persist backoff: exponential, capped, latched. */
	CHECK(at_guide_persist_retry_due(0, 1000, 1000));
	CHECK(!at_guide_persist_retry_due(1, 1000, 5999));
	CHECK(at_guide_persist_retry_due(1, 1000, 6000));
	CHECK(!at_guide_persist_retry_due(2, 1000, 10999));
	CHECK(at_guide_persist_retry_due(2, 1000, 11000));
	CHECK(at_guide_persist_retry_due(7, 0, 120000));
	CHECK(!at_guide_persist_retry_due(7, 0, 119999));
	CHECK(!at_guide_persist_retry_due(8, 0, 0x7FFFFFFFu));
	CHECK(AT_GUIDE_HIT_DRAIN_MAX > 0 &&
	      AT_GUIDE_HIT_DRAIN_MAX < AT_GUIDE_HIT_RING_SIZE);
	/* saw_guide_active init: Guide closes before first
	 * tick -> panel closes, no timeout limbo. */
	{
		AtGuidePanel p;
		at_guide_panel_init(&p);
		at_guide_panel_open_at_ex(&p, 1000, true);
		CHECK(p.saw_guide_active);
		CHECK(at_guide_panel_tick(&p, 1100, true, false,
					  false) == AT_GUIDE_ACT_CLOSE);
		CHECK(p.last_close == AT_GUIDE_CLOSE_GUIDE);
	}
}

int main(void)
{
	test_mode_parse();
	test_guard();
	test_install_due();
	test_scan();
	test_chain();
	test_suppress_policy();
	test_panel_nav();
	test_draw();
	test_guard_strict_and_exercised();
	test_chain_proof();
	test_scan_kernel_and_overflow();
	test_panel_tick_input_ring_queue();
	test_draw_wrap_notice();
	test_p1_gates();
	printf("test_guide: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
