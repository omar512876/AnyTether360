// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for plugin/src/guide.c (Guide row spike pure layer).
#define _GNU_SOURCE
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
	CHECK(parse("4", &v) == AT_GUIDE_XUI && v);
	CHECK(parse("xui\n", &v) == AT_GUIDE_XUI && v);
	CHECK(parse(" XUI ", &v) == AT_GUIDE_XUI && v);
	CHECK(parse("5", &v) == AT_GUIDE_XUI_COPY && v);
	CHECK(parse("6", &v) == AT_GUIDE_XUI_ROW && v);
	CHECK(parse("xui-reset", &v) == AT_GUIDE_OFF && !v);
	CHECK_STR(at_guide_mode_name(AT_GUIDE_XUI), "xui");
	CHECK(parse("yes", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("2x", &v) == AT_GUIDE_OFF && !v);
	CHECK(parse("row panel", &v) == AT_GUIDE_OFF && !v);
	CHECK(at_guide_parse_mode(NULL, 0, &v) == AT_GUIDE_OFF && !v);
	CHECK_STR(at_guide_mode_name(AT_GUIDE_PANEL), "panel");
	CHECK_STR(at_guide_mode_name(AT_GUIDE_OFF), "off");
	/* row-reset: ROW + guard_reset bit, exact token only. */
	bool reset = true;
	CHECK(at_guide_parse_mode_ex("row", 3, &v, &reset) ==
	      AT_GUIDE_ROW && v && !reset);
	CHECK(at_guide_parse_mode_ex("row-reset", 9, &v, &reset) ==
	      AT_GUIDE_ROW && v && reset);
	CHECK(at_guide_parse_mode_ex(" ROW-RESET\r\n", 12, &v,
				     &reset) == AT_GUIDE_ROW &&
	      v && reset);
	CHECK(parse("row-reset", &v) == AT_GUIDE_ROW && v);
	CHECK(at_guide_parse_mode_ex("probe-reset", 11, &v,
				     &reset) == AT_GUIDE_OFF &&
	      !v && !reset);
	CHECK(at_guide_parse_mode_ex("panel-reset", 11, &v,
				     &reset) == AT_GUIDE_OFF &&
	      !v && !reset);
	CHECK(at_guide_parse_mode_ex("row-resetx", 10, &v, &reset) ==
	      AT_GUIDE_OFF && !v && !reset);
	CHECK(at_guide_parse_mode_ex("2-reset", 7, &v, &reset) ==
	      AT_GUIDE_OFF && !v && !reset);
	CHECK(at_guide_parse_mode_ex(NULL, 0, &v, &reset) ==
	      AT_GUIDE_OFF && !v && !reset);
	CHECK(at_guide_parse_mode_ex("row-reset", 9, NULL, NULL) ==
	      AT_GUIDE_ROW);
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
	/* v8.6 evidence shape: strikes=1 blacklist=0xC (row+
	 * panel), risky consumed. Plain row downgrades to
	 * probe and keeps the guard; row-reset clears it. */
	at_guide_guard_init(&g);
	g.strikes = 1;
	g.blacklist_mask = (1u << AT_GUIDE_ROW) |
			   (1u << AT_GUIDE_PANEL);
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_ROW, false);
	CHECK(d.effective == AT_GUIDE_PROBE && d.downgraded &&
	      !d.guard_reset_applied);
	CHECK(g.strikes == 1 && g.blacklist_mask == 0xCu);
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_ROW, true);
	CHECK(d.effective == AT_GUIDE_ROW && !d.downgraded &&
	      !d.safe_mode && d.guard_reset_applied);
	CHECK(g.strikes == 0 && g.blacklist_mask == 0);
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_ROW));
	/* Reset is row-only: panel/probe requests ignore it. */
	at_guide_guard_init(&g);
	g.strikes = 1;
	g.blacklist_mask = 0xCu;
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_PANEL, true);
	CHECK(d.effective == AT_GUIDE_PROBE &&
	      !d.guard_reset_applied && g.blacklist_mask == 0xCu);
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_PROBE, true);
	CHECK(!d.guard_reset_applied && g.strikes == 1);
	/* Leftover risky is still consumed/reported, then
	 * cleared: strike evidence is not hidden by reset. */
	at_guide_guard_init(&g);
	g.strikes = 1;
	g.risky_mode = AT_GUIDE_ROW;
	g.exercised_mask = 1u << AT_GUIDE_ROW;
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_ROW, true);
	CHECK(d.strike_added && d.strike_exercised &&
	      d.guard_reset_applied);
	CHECK(d.effective == AT_GUIDE_ROW && !d.safe_mode);
	CHECK(g.strikes == 0 && g.blacklist_mask == 0 &&
	      g.risky_mode == 0 && g.exercised_mask == 0);
	/* Safe mode (2 strikes) lifted only by row-reset. */
	at_guide_guard_init(&g);
	g.strikes = AT_GUIDE_MAX_STRIKES;
	g.blacklist_mask = 0xCu;
	d = at_guide_boot_decide(&g, AT_GUIDE_ROW);
	CHECK(d.safe_mode && d.effective == AT_GUIDE_OFF);
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_ROW, true);
	CHECK(!d.safe_mode && d.effective == AT_GUIDE_ROW &&
	      g.strikes == 0 && g.blacklist_mask == 0);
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
	CHECK(!at_guide_install_due(AT_GUIDE_XUI, 59999, 0, false));
	CHECK(at_guide_install_due(AT_GUIDE_XUI, 60000, 0, false));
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
		       a421 = xam + 0x3000, a420 = xam + 0x4000;
	put_thunk(img, 4, a714);
	put_thunk(img, 12, a421);
	put_thunk(img, 20, xam + 0x9000); /* other xam import */
	put_thunk(img, 28, 0x91000000u);  /* foreign hook */
	put_thunk(img, 48, a420);  /* 420 watch (v8.7) */
	img[40] = a714;			  /* import slot */
	img[41] = a745;			  /* slot, no thunk */
	img[42] = 0x3D600000u;		  /* partial pattern */
	img[43] = a420; /* 420 slot */
	uint32_t watch[AT_GUIDE_WATCH_COUNT] = { a714, a745, a421, a420 };
	AtGuideScan s;
	at_guide_scan_image(img, 64, watch, 0x913E0000u, 0x80000u, xam, xam_size, &s);
	CHECK(s.thunk_total == 5);
	CHECK(AT_GUIDE_WATCH_COUNT == 4);
	CHECK(s.site_count[3] == 1 && s.sites[3][0].offset == 192 &&
	      s.sites[3][0].target == a420);
	CHECK(s.slot_count[3] == 1 &&
	      s.slot_sites[3][0].offset == 172);
	CHECK(s.site_count[0] == 1 && s.sites[0][0].offset == 16 &&
	      s.sites[0][0].target == a714);
	CHECK(s.site_count[1] == 0); /* 745: slot only, no thunk */
	CHECK(s.site_count[2] == 1 && s.sites[2][0].offset == 48);
	CHECK(s.slot_count[0] == 1 && s.slot_count[1] == 1 &&
	      s.slot_count[2] == 0 && s.slot_count[3] == 1);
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
	/* 420 watch is log+chain only, even pinned+ready. */
	ctx.ordinal = AT_GUIDE_ORD_LAUNCH_TITLE;
	CHECK(!at_guide_suppress_decide(&ctx, &rr));
	CHECK(rr == AT_GUIDE_SUPPRESS_NOT_421);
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
	s.plugin_ip = (10u << 24) | (20u << 16) | (30u << 8) | 24u;
	s.title_phone_ip = (10u << 24) | (20u << 16) | (30u << 8) | 11u;
	s.gateway = (10u << 24) | (20u << 16) | (30u << 8) | 1u;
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
	CHECK(draw_has_text(cmds, n, "tether360"));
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
	CHECK(draw_has_text(cmds, n, "tether360"));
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
	proof.ordinal = AT_GUIDE_ORD_LAUNCH_TITLE;
	proof.slot_addr = hud + 0x8000;
	CHECK(at_guide_chain_decide(0x91000000u, stock, hud,
				    hud_size, xam, xam_size, &proof,
				    &r) == AT_GUIDE_CHAIN_FOREIGN);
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
	uint32_t watch[AT_GUIDE_WATCH_COUNT] = { 0x81700000u, 0, 0, 0 };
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
	/* Slot patchable: unique slot in IAT region only. */
	memset(&sc, 0, sizeof sc);
	CHECK(!at_guide_scan_slot_patchable(&sc, 0));
	CHECK(!at_guide_scan_slot_patchable(NULL, 0));
	CHECK(!at_guide_scan_slot_patchable(&sc, 99));
	sc.slot_count[1] = 1;
	sc.slot_sites[1][0].offset = 0x4A8u; /* 745 evidence */
	CHECK(at_guide_scan_slot_patchable(&sc, 1));
	sc.slot_sites[1][0].offset = 0x728u; /* 421 evidence */
	CHECK(at_guide_scan_slot_patchable(&sc, 1));
	sc.slot_sites[1][0].offset = 0x3FCu; /* below IAT */
	CHECK(!at_guide_scan_slot_patchable(&sc, 1));
	sc.slot_sites[1][0].offset = 0x800u; /* above IAT */
	CHECK(!at_guide_scan_slot_patchable(&sc, 1));
	sc.slot_sites[1][0].offset = 0x4A8u;
	sc.slot_count[1] = 2; /* duplicate refuses */
	CHECK(!at_guide_scan_slot_patchable(&sc, 1));
	/* Scan records slot site offset/target. */
	static uint32_t img2[0x200];
	memset(img2, 0, sizeof img2);
	img2[0x4A8 / 4] = 0x816CB168u;
	uint32_t watch2[AT_GUIDE_WATCH_COUNT] = { 0, 0x816CB168u, 0,
						  0x816A1820u };
	at_guide_scan_image(img2, 0x200, watch2, 0x913E0000u,
			    0x80000u, 0x815F0000u, 0x610000u, &sc);
	CHECK(sc.slot_count[1] == 1 &&
	      sc.slot_sites[1][0].offset == 0x4A8u &&
	      at_guide_scan_slot_patchable(&sc, 1));
	/* 420 slot in IAT region is slot-patchable (idx 3);
	 * absent 420 slot (v8.6 dump) is not. */
	CHECK(sc.slot_count[3] == 0 &&
	      !at_guide_scan_slot_patchable(&sc, 3));
	img2[0x600 / 4] = 0x816A1820u;
	at_guide_scan_image(img2, 0x200, watch2, 0x913E0000u,
			    0x80000u, 0x815F0000u, 0x610000u, &sc);
	CHECK(sc.slot_count[3] == 1 &&
	      sc.slot_sites[3][0].offset == 0x600u &&
	      at_guide_scan_slot_patchable(&sc, 3));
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
	/* row-reset bit compared exactly (mid-boot edit of
	 * row <-> row-reset disables, never arms reset). */
	CHECK(at_guide_flag_unchanged_ex(AT_GUIDE_ROW, true,
					 AT_GUIDE_ROW, true, true));
	CHECK(at_guide_flag_unchanged_ex(AT_GUIDE_ROW, false,
					 AT_GUIDE_ROW, false, true));
	CHECK(!at_guide_flag_unchanged_ex(AT_GUIDE_ROW, true,
					  AT_GUIDE_ROW, false, true));
	CHECK(!at_guide_flag_unchanged_ex(AT_GUIDE_ROW, false,
					  AT_GUIDE_ROW, true, true));
	CHECK(!at_guide_flag_unchanged_ex(AT_GUIDE_ROW, true,
					  AT_GUIDE_ROW, true, false));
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

static void test_settings_target(void)
{
	/* Omar 2026-12-23: Settings area, not Media. Only
	 * Family Settings may ever be repurposed, and only
	 * pinned + fallback. Everything else refuses. */
	CHECK(at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_FAMILY, true, true));
	CHECK(!at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_FAMILY, false, true));
	CHECK(!at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_FAMILY, true, false));
	CHECK(!at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_PREFERENCES, true, true));
	CHECK(!at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_SYSTEM, true, true));
	CHECK(!at_guide_settings_repurpose_ok(
		AT_GUIDE_SETTINGS_TURN_OFF, true, true));
	CHECK(at_guide_settings_entry_name(
		AT_GUIDE_SETTINGS_FAMILY)[0] == 'F');
}

static void test_probe_v2_slots(void)
{
	/* xam image + resolved ordinal table (ascending). */
	const uint32_t xam = 0x815F0000u, xam_size = 0x610000u;
	AtGuideOrdinalAddr table[4] = {
		{ 421, xam + 0xB0D70u },
		{ 656, xam + 0xAAC08u },
		{ 714, xam + 0xD5508u },
		{ 745, xam + 0xEB168u },
	};
	CHECK(at_guide_ordinal_for_addr(table, 4, xam + 0xD5508u) == 714);
	CHECK(at_guide_ordinal_for_addr(table, 4, xam + 0x1234u) == 0);
	CHECK(at_guide_ordinal_for_addr(table, 4, 0) == 0);
	CHECK(at_guide_ordinal_for_addr(NULL, 4, xam) == 0);
	/* Alias: lowest ordinal in table order wins. */
	{
		AtGuideOrdinalAddr alias[2] = { { 100, xam + 0x10u },
						{ 200, xam + 0x10u } };
		CHECK(at_guide_ordinal_for_addr(alias, 2, xam + 0x10u) ==
		      100);
	}
	/* Slot scan: matched, unmatched-in-xam, out-of-range,
	 * boundary (xam_base+xam_size excluded). */
	{
		uint32_t img[8] = { 0, xam + 0xD5508u, 0x913E0000u,
				    xam + 0x9999u, xam, xam + xam_size,
				    xam + xam_size - 4u, 0xFFFFFFFFu };
		AtGuideSlotDump d;
		at_guide_scan_slots(img, 8, xam, xam_size, table, 4, &d);
		CHECK(d.total == 4);
		CHECK(d.kept == 4);
		CHECK(d.overflow == 0);
		CHECK(d.matched == 1);
		CHECK(d.slots[0].offset == 4);
		CHECK(d.slots[0].ordinal == 714);
		CHECK(d.slots[1].ordinal == 0);
		CHECK(d.slots[3].value == xam + xam_size - 4u);
	}
	/* Overflow: kept capped, totals honest. */
	{
		static uint32_t many[AT_GUIDE_SLOT_MAX + 10];
		for (uint32_t i = 0; i < AT_GUIDE_SLOT_MAX + 10; i++)
			many[i] = xam + 0x100u;
		AtGuideSlotDump d;
		at_guide_scan_slots(many, AT_GUIDE_SLOT_MAX + 10, xam,
				    xam_size, table, 4, &d);
		CHECK(d.kept == AT_GUIDE_SLOT_MAX);
		CHECK(d.total == AT_GUIDE_SLOT_MAX + 10);
		CHECK(d.overflow == 10);
	}
	/* Degenerate inputs: empty dump, no crash. */
	{
		AtGuideSlotDump d;
		uint32_t img[1] = { xam };
		at_guide_scan_slots(NULL, 1, xam, xam_size, table, 4, &d);
		CHECK(d.total == 0 && d.kept == 0);
		at_guide_scan_slots(img, 1, xam, 0, table, 4, &d);
		CHECK(d.total == 0);
		at_guide_scan_slots(img, 0, xam, xam_size, table, 4, &d);
		CHECK(d.total == 0);
	}
}

static void test_probe_v2_tracker_markers(void)
{
	AtGuideUiTracker t;
	at_guide_ui_tracker_init(&t);
	uint32_t dur = 999;
	/* Seed silently, no event either way. */
	CHECK(at_guide_ui_tracker_update(&t, false, 1000, &dur) ==
	      AT_GUIDE_UI_NONE);
	CHECK(at_guide_ui_tracker_update(&t, false, 2000, &dur) ==
	      AT_GUIDE_UI_NONE);
	CHECK(at_guide_ui_tracker_update(&t, true, 3000, &dur) ==
	      AT_GUIDE_UI_OPENED);
	CHECK(t.opens == 1);
	CHECK(at_guide_ui_tracker_update(&t, true, 4000, &dur) ==
	      AT_GUIDE_UI_NONE);
	CHECK(at_guide_ui_tracker_update(&t, false, 8500, &dur) ==
	      AT_GUIDE_UI_CLOSED);
	CHECK(dur == 5500);
	CHECK(t.closes == 1);
	/* Seeded while open: close still measures duration. */
	at_guide_ui_tracker_init(&t);
	CHECK(at_guide_ui_tracker_update(&t, true, 100, NULL) ==
	      AT_GUIDE_UI_NONE);
	CHECK(at_guide_ui_tracker_update(&t, false, 350, &dur) ==
	      AT_GUIDE_UI_CLOSED);
	CHECK(dur == 250);

	AtGuideMarkerState s;
	at_guide_marker_init(&s);
	AtGuideMarker m;
	CHECK(at_guide_marker_next(&s, AT_GUIDE_BTN_A, 1000, true, &m));
	CHECK(m.seq == 1 && m.button == AT_GUIDE_BTN_A && m.ui_active);
	CHECK(m.pressed == AT_GUIDE_PAD_A &&
	      m.buttons == AT_GUIDE_PAD_A && m.pad == 0);
	CHECK(at_guide_marker_next(&s, AT_GUIDE_BTN_B, 2000, true, &m));
	CHECK(m.seq == 2);
	/* Any edge raw: DPad, Start+A, Guide. */
	at_guide_marker_init(&s);
	CHECK(at_guide_marker_next_ex(&s, 0, AT_GUIDE_PAD_DPAD_DOWN,
				      AT_GUIDE_PAD_DPAD_DOWN, 3000,
				      true, &m));
	CHECK(m.button == AT_GUIDE_BTN_NONE && m.pad == 0 &&
	      m.pressed == AT_GUIDE_PAD_DPAD_DOWN &&
	      m.buttons == AT_GUIDE_PAD_DPAD_DOWN);
	CHECK(at_guide_marker_next_ex(
		&s, 2, AT_GUIDE_PAD_START | AT_GUIDE_PAD_A,
		AT_GUIDE_PAD_START | AT_GUIDE_PAD_A |
			AT_GUIDE_PAD_DPAD_LEFT,
		4000, true, &m));
	CHECK(m.button == AT_GUIDE_BTN_A && m.pad == 2 &&
	      m.pressed == (AT_GUIDE_PAD_START | AT_GUIDE_PAD_A) &&
	      (m.buttons & AT_GUIDE_PAD_DPAD_LEFT));
	CHECK(at_guide_marker_next_ex(&s, 0, AT_GUIDE_PAD_GUIDE,
				      AT_GUIDE_PAD_GUIDE, 5000, true,
				      &m));
	CHECK(m.button == AT_GUIDE_BTN_NONE &&
	      m.pressed == AT_GUIDE_PAD_GUIDE);
	at_guide_marker_init(&s);
	CHECK(at_guide_marker_next(&s, AT_GUIDE_BTN_A, 1000, true, &m));
	CHECK(at_guide_marker_next(&s, AT_GUIDE_BTN_B, 2000, true, &m));
	/* Cap: past AT_GUIDE_MARKER_MAX refuses + counts. */
	for (uint32_t i = 2; i < AT_GUIDE_MARKER_MAX; i++)
		CHECK(at_guide_marker_next(&s, AT_GUIDE_BTN_A, i, true,
					   NULL));
	CHECK(!at_guide_marker_next(&s, AT_GUIDE_BTN_A, 9999, true, &m));
	CHECK(s.dropped == 1);
	CHECK(s.seq == AT_GUIDE_MARKER_MAX);
}


/* v8.8 hud XUI row-addition probe (read-only). */
static void put_ascii(uint8_t *img, uint32_t off, const char *str)
{
	while (*str)
		img[off++] = (uint8_t)*str++;
}
static void put_utf16(uint8_t *img, uint32_t off, const char *str,
		      bool be)
{
	while (*str) {
		img[off++] = be ? 0 : (uint8_t)*str;
		img[off++] = be ? (uint8_t)*str : 0;
		str++;
	}
}

static void test_xui_probe(void)
{
	/* Guard: xui survives row/panel blacklist, never risky,
	 * safe mode (2 strikes) still forces off like probe. */
	AtGuideGuard g;
	at_guide_guard_init(&g);
	g.strikes = 0; /* leftover risky adds the 1st strike */
	g.blacklist_mask = (1u << AT_GUIDE_ROW) |
			   (1u << AT_GUIDE_PANEL);
	g.risky_mode = AT_GUIDE_ROW; /* v8.7 leftover shape */
	AtGuideBootDecision d = at_guide_boot_decide(&g, AT_GUIDE_XUI);
	CHECK(d.strike_added && d.effective == AT_GUIDE_XUI);
	CHECK(!d.downgraded && !d.safe_mode);
	CHECK(!at_guide_guard_begin_risky(&g, AT_GUIDE_XUI));
	CHECK(!at_guide_guard_mark_exercised(&g, AT_GUIDE_XUI));
	at_guide_guard_init(&g);
	g.strikes = 2;
	d = at_guide_boot_decide(&g, AT_GUIDE_XUI);
	CHECK(d.safe_mode && d.effective == AT_GUIDE_OFF);
	/* Flag unchanged compare works for xui. */
	CHECK(at_guide_flag_unchanged_ex(AT_GUIDE_XUI, false,
					 AT_GUIDE_XUI, false, true));
	CHECK(!at_guide_flag_unchanged_ex(AT_GUIDE_XUI, false,
					  AT_GUIDE_PROBE, false, true));

	/* String scan: ascii + utf16be + utf16le, offsets, ctx. */
	static uint8_t img[4096];
	memset(img, 0, sizeof img);
	put_ascii(img, 0x100, "Preferences");
	put_utf16(img, 0x200, "Family Settings", true);
	put_utf16(img, 0x300, "System Settings", false);
	put_ascii(img, 0x400, "Turn Off Console");
	put_ascii(img, 0x500, "Media");
	/* Noise: partial / wrong case must not match. */
	put_ascii(img, 0x600, "preferenc");
	put_ascii(img, 0x700, "MEDIA");
	static AtGuideXuiStringDump sd;
	at_guide_xui_scan_strings(img, sizeof img, &sd);
	/* Preferences, Family, Settings(be), System,
	 * Settings(le), Turn Off, Media = 7 (overlaps count). */
	CHECK(sd.total == 7 && sd.kept == 7 && sd.overflow == 0);
	CHECK(sd.per_label_total[0] == 1); /* Preferences */
	CHECK(sd.per_label_total[1] == 1); /* Family */
	CHECK(sd.per_label_total[2] == 1); /* System */
	CHECK(sd.per_label_total[3] == 1); /* Turn Off */
	CHECK(sd.per_label_total[4] == 2); /* Settings */
	CHECK(sd.per_label_total[5] == 1); /* Media */
	CHECK(sd.hits[0].offset == 0x100 &&
	      sd.hits[0].label == 0 &&
	      sd.hits[0].encoding == AT_GUIDE_XUI_ENC_ASCII);
	/* BE context word at hit: "Pref" = 0x50726566. */
	CHECK(sd.hits[0].ctx_offset == 0x100 - 16);
	CHECK(sd.hits[0].ctx[4] == 0x50726566u);
	bool saw_be = false, saw_le = false;
	for (uint32_t i = 0; i < sd.kept; i++) {
		if (sd.hits[i].offset == 0x200 &&
		    sd.hits[i].encoding == AT_GUIDE_XUI_ENC_UTF16BE)
			saw_be = true;
		if (sd.hits[i].offset == 0x300 &&
		    sd.hits[i].encoding == AT_GUIDE_XUI_ENC_UTF16LE)
			saw_le = true;
	}
	CHECK(saw_be && saw_le);
	CHECK_STR(at_guide_xui_label(0), "Preferences");
	CHECK_STR(at_guide_xui_label(3), "Turn Off");
	CHECK_STR(at_guide_xui_encoding_name(
		AT_GUIDE_XUI_ENC_UTF16BE), "utf16be");
	/* Empty/NULL scan is an honest empty dump. */
	at_guide_xui_scan_strings(NULL, 0, &sd);
	CHECK(sd.total == 0 && sd.kept == 0);
	at_guide_xui_scan_strings(img, 0, &sd);
	CHECK(sd.total == 0);

	/* Pointer + array scan over a word image (hud base
	 * evidence value). Settings-list shape at word 64:
	 * Preferences/Family/System/Turn Off pointers. */
	at_guide_xui_scan_strings(img, sizeof img, &sd);
	static uint32_t words[256];
	memset(words, 0, sizeof words);
	const uint32_t hud = 0x913E0000u;
	words[10] = hud + 0x100; /* lone Preferences ptr */
	words[64] = hud + 0x100;
	words[65] = hud + 0x200;
	words[66] = hud + 0x300;
	words[67] = hud + 0x400;
	words[68] = hud + 0x101; /* mid-string: never counts */
	words[80] = hud + 0x500; /* repeated Media x4: distinct 1 */
	words[81] = hud + 0x500;
	words[82] = hud + 0x500;
	words[83] = hud + 0x500;
	static AtGuideXuiPtrDump pd;
	at_guide_xui_scan_pointers(words, 256, hud, &sd, &pd);
	CHECK(pd.total == 9 && pd.kept == 9 && pd.overflow == 0);
	CHECK(pd.hits[0].offset == 40 && pd.hits[0].label == 0 &&
	      pd.hits[0].string_offset == 0x100);
	CHECK(pd.hits[0].ctx[4] == hud + 0x100);
	static AtGuideXuiArrayDump ad;
	at_guide_xui_scan_arrays(words, 256, hud, &sd, &ad);
	CHECK(ad.total == 1 && ad.kept == 1);
	CHECK(ad.hits[0].offset == 64 * 4 && ad.hits[0].distinct == 4);
	CHECK(ad.hits[0].label[0] == 0 && ad.hits[0].label[1] == 1 &&
	      ad.hits[0].label[2] == 2 && ad.hits[0].label[3] == 3);
	CHECK(ad.hits[0].ctx[4] == hud + 0x100);
	/* No strings = no pointers/arrays, honestly. */
	at_guide_xui_scan_strings(NULL, 0, &sd);
	at_guide_xui_scan_pointers(words, 256, hud, &sd, &pd);
	CHECK(pd.total == 0);
	at_guide_xui_scan_arrays(words, 256, hud, &sd, &ad);
	CHECK(ad.total == 0);
	at_guide_xui_scan_arrays(words, 3, hud, &sd, &ad);
	CHECK(ad.total == 0);

	/* Caps: flood of "Media" saturates kept, counts total. */
	static uint8_t flood[8192];
	for (uint32_t i = 0; i + 6 <= sizeof flood; i += 6)
		put_ascii(flood, i, "Media ");
	at_guide_xui_scan_strings(flood, sizeof flood, &sd);
	CHECK(sd.kept == AT_GUIDE_XUI_STRING_MAX);
	CHECK(sd.total > sd.kept);
	CHECK(sd.overflow == sd.total - sd.kept);
	CHECK(sd.per_label_kept[5] == AT_GUIDE_XUI_STRING_MAX);

	/* Dump scheduling gate. */
	{
		static uint8_t timg[0x2400];
		static uint32_t twords[0x900];
		AtGuideXuiTableStringDump tsd;
		AtGuideXuiTablePtrDump tpd;
		memset(timg, 0, sizeof timg);
		memcpy(timg + 0x208C, "Preferences", 12);
		memcpy(timg + 0x209E, "Guide/Settings/Preferences/", 28);
		at_guide_xui_scan_table_strings(timg, sizeof timg, &tsd);
		CHECK(tsd.total == 2 && tsd.kept == 2);
		CHECK(tsd.hits[0].offset == 0x208C);
		CHECK_STR(tsd.hits[1].text,
			  "Guide/Settings/Preferences/");
		at_guide_xui_scan_table_strings(NULL, 0, &tsd);
		CHECK(tsd.total == 0);
		memset(twords, 0, sizeof twords);
		twords[0x100] = 0x913E0000u + 0x208Cu;
		twords[0x101] = 0x913E0000u + 0x1000u;
		at_guide_xui_scan_table_pointers(twords, 0x900,
						 0x913E0000u, &tpd);
		CHECK(tpd.total == 1 && tpd.kept == 1);
		CHECK(tpd.hits[0].target_offset == 0x208C);
		at_guide_xui_scan_table_pointers(NULL, 0, 0, &tpd);
		CHECK(tpd.total == 0);
	}
	/* v8.10 code refs: lis+ori / lis+addi into table. */
	{
		static uint32_t cw[64];
		AtGuideXuiCodeRefDump crd;
		memset(cw, 0, sizeof cw);
		/* lis r3,0x913E ; ori r3,r3,0x202C */
		cw[4] = (15u<<26)|(3u<<21)|0x913Eu;
		cw[5] = (24u<<26)|(3u<<21)|(3u<<16)|0x202Cu;
		/* lis r4,0x913E ; addi r4,r4,0x208C */
		cw[8] = (15u<<26)|(4u<<21)|0x913Eu;
		cw[9] = (14u<<26)|(4u<<21)|(4u<<16)|0x208Cu;
		/* lis r5,0x913E ; ori r5,r5,0x1000 (outside) */
		cw[12] = (15u<<26)|(5u<<21)|0x913Eu;
		cw[13] = (24u<<26)|(5u<<21)|(5u<<16)|0x1000u;
		/* lis r6,0x1234 (wrong hi) ; ori into region */
		cw[16] = (15u<<26)|(6u<<21)|0x1234u;
		cw[17] = (24u<<26)|(6u<<21)|(6u<<16)|0x202Cu;
		at_guide_xui_scan_code_refs(cw, 64, 0x913E0000u, &crd);
		CHECK(crd.lis_sites == 3);
		CHECK(crd.total == 2 && crd.kept == 2);
		CHECK(crd.hits[0].target_offset == 0x202C);
		CHECK(crd.hits[0].kind == 0 && crd.hits[0].reg == 3);
		CHECK(crd.hits[1].target_offset == 0x208C);
		CHECK(crd.hits[1].kind == 1);
		at_guide_xui_scan_code_refs(NULL, 0, 0, &crd);
		CHECK(crd.total == 0 && crd.lis_sites == 0);
	}
	/* v8.11 branch refs + wide code refs. */
	{
		static uint32_t bw[0x5000];
		AtGuideXuiBranchRefDump brd;
		AtGuideXuiCodeRefDump wrd;
		memset(bw, 0, sizeof bw);
		/* bl from 0x2000 to 0x10168 */
		bw[0x2000/4] = (18u<<26) | ((0x10168u-0x2000u) & 0x03FFFFFCu) | 1u;
		/* b from 0x3000 to 0x10168 */
		bw[0x3000/4] = (18u<<26) | ((0x10168u-0x3000u) & 0x03FFFFFCu);
		/* bl backwards from 0x11000 to 0x10168 */
		bw[0x11000/4] = (18u<<26) |
			((uint32_t)(0x10168 - 0x11000) & 0x03FFFFFCu) | 1u;
		/* bl to outside window */
		bw[0x4000/4] = (18u<<26) | ((0x20000u-0x4000u) & 0x03FFFFFCu) | 1u;
		at_guide_xui_scan_branch_refs(bw, 0x5000, 0x100C0u, 0x101A0u, &brd);
		CHECK(brd.total == 3 && brd.kept == 3);
		CHECK(brd.hits[0].offset == 0x2000 && brd.hits[0].link == 1);
		CHECK(brd.hits[1].link == 0);
		CHECK(brd.hits[2].offset == 0x11000 &&
		      brd.hits[2].target_offset == 0x10168);
		at_guide_xui_scan_branch_refs(NULL, 0, 0, 0, &brd);
		CHECK(brd.total == 0);
		/* wide range catches 0x2328 default-string ref */
		bw[4] = (15u<<26)|(7u<<21)|0x913Eu;
		bw[5] = (14u<<26)|(7u<<21)|(7u<<16)|0x2328u;
		at_guide_xui_scan_code_refs_range(bw, 64, 0x913E0000u,
						  0x1C00u, 0x2800u, &wrd);
		CHECK(wrd.total == 1 && wrd.hits[0].target_offset == 0x2328);
		at_guide_xui_scan_code_refs(bw, 64, 0x913E0000u, &wrd);
		CHECK(wrd.total == 0);
	}
	/* v8.12 stub targets: stub0 words from hardware dump. */
	{
		static uint32_t sw[0x10560/4];
		uint32_t off[3];
		memset(sw, 0, sizeof sw);
		uint32_t b = AT_GUIDE_XUI_STUB_OFF / 4u;
		sw[b+0]=0x3D60913Eu; sw[b+1]=0x3D40913Eu;
		sw[b+2]=0x3D20913Eu; sw[b+3]=0x38CB230Cu;
		sw[b+4]=0x388A2304u; sw[b+5]=0x38A922F4u;
		sw[b+6]=0x48000384u;
		CHECK(at_guide_xui_stub_targets(sw, 0x10560/4, 0, off));
		CHECK(off[0]==0x230C && off[1]==0x2304 && off[2]==0x22F4);
		CHECK(at_guide_xui_stub_targets(sw, 0x10560/4, 33, off));
		CHECK(off[0]==0 && off[1]==0 && off[2]==0);
		CHECK(!at_guide_xui_stub_targets(sw, 0x10560/4, 34, off));
		CHECK(!at_guide_xui_stub_targets(NULL, 0, 0, off));
		CHECK(!at_guide_xui_stub_targets(sw, 16, 0, off));
	}
	/* v8.13 li r3 scan. */
	{
		static uint32_t lw[64];
		AtGuideXuiLiDump lid;
		memset(lw, 0, sizeof lw);
		lw[1]=0x38600011u; lw[2]=0x3860000Eu;
		lw[3]=0x38600013u; lw[4]=0x38600014u;
		lw[5]=0x38800011u; lw[6]=0x3860FFFFu;
		at_guide_xui_scan_li_r3(lw, 64, 14u, 19u, &lid);
		CHECK(lid.total == 3 && lid.kept == 3);
		CHECK(lid.hits[0].imm == 17 && lid.hits[0].offset == 4);
		CHECK(lid.hits[1].imm == 14 && lid.hits[2].imm == 19);
		at_guide_xui_scan_li_r3(NULL, 0, 14u, 19u, &lid);
		CHECK(lid.total == 0);
	}
	CHECK(at_guide_xui_dump_due(0, true, 1000, 1000));
	CHECK(!at_guide_xui_dump_due(0, true, 999, 1000));
	CHECK(!at_guide_xui_dump_due(0, false, 2000, 1000));
	CHECK(!at_guide_xui_dump_due(0, true, 2000, 0));
	CHECK(!at_guide_xui_dump_due(AT_GUIDE_XUI_MAX_DUMPS, true,
				     2000, 1000));

	/* Ordinal names: xsdk-known only, never guessed. */
	CHECK_STR(at_guide_ordinal_known_name(714),
		  "XamShowMessageBoxUI");
	CHECK_STR(at_guide_ordinal_known_name(420),
		  "XamLoaderLaunchTitle");
	CHECK_STR(at_guide_ordinal_known_name(656),
		  "XNotifyQueueUI");
	CHECK_STR(at_guide_ordinal_known_name(528),
		  "XamUserGetSigninState");
	CHECK_STR(at_guide_ordinal_known_name(421),
		  "unknown-wmc-fallback");
	CHECK(at_guide_ordinal_known_name(745) == NULL);
	CHECK(at_guide_ordinal_known_name(702) == NULL);
	CHECK(at_guide_ordinal_known_name(800) == NULL);
	CHECK(at_guide_ordinal_known_name(0) == NULL);
}

static void test_xuiz_copy_probe(void)
{
	/* Synthetic XUIZ: header + 2 entries + data. */
	static uint8_t arc[256];
	memset(arc, 0, sizeof arc);
	memcpy(arc, "XUIZ", 4);
	arc[7] = 3; /* version BE */
	/* name table, NO trailing NUL: entry1 9+11=20, entry2 9+23=32 => 52 */
	uint32_t ntl = 52, total = 0x16 + ntl + 0x10 + 0x357;
	arc[8] = total >> 24; arc[9] = total >> 16;
	arc[10] = total >> 8; arc[11] = total;
	arc[19] = ntl; arc[21] = 2; /* count BE u16 */
	uint8_t *e1 = arc + 0x16;
	e1[3] = 0x10; /* size 0x10, offset 0 */
	e1[8] = 11; memcpy(e1 + 9, "Strings.xus", 11);
	uint8_t *e2 = e1 + 20;
	e2[2] = 0x03; e2[3] = 0x57; /* size 0x357 */
	e2[7] = 0x10; /* offset 0x10 */
	e2[8] = 23; memcpy(e2 + 9, "SettingsTabSignedIn.xur", 23);
	CHECK(at_guide_xuiz_name_table_len(arc, total) == ntl);
	AtGuideXuizEntry en;
	CHECK(at_guide_xuiz_find(arc, total,
				 "SettingsTabSignedIn.xur", &en));
	CHECK(en.size == 0x357 && en.offset == 0x10);
	CHECK(en.data_off == 0x16 + ntl + 0x10);
	CHECK(en.entry_off == 0x16 + 20);
	CHECK(!at_guide_xuiz_find(arc, total, "Nope.xur", &en));
	arc[0] = 'Q';
	CHECK(at_guide_xuiz_name_table_len(arc, total) == 0);
	CHECK(!at_guide_xuiz_find(arc, total,
				  "SettingsTabSignedIn.xur", &en));
	arc[0] = 'X'; e2[7] = 0x11; /* non-cumulative offset */
	CHECK(!at_guide_xuiz_find(arc, total,
				  "SettingsTabSignedIn.xur", &en));
	e2[7] = 0x10;
	uint32_t off = 0;
	CHECK(at_guide_xuiz_offset_for_buffer(
		0x913E0000u, AT_GUIDE_XUIZ_ARCHIVE_OFF, 0x35EFu,
		0x91580000u, &off));
	CHECK(off == 0x91580000u - (0x913E0000u + 0x20000u +
				    0x16u + 0x35EFu));
	CHECK(!at_guide_xuiz_offset_for_buffer(
		0x913E0000u, AT_GUIDE_XUIZ_ARCHIVE_OFF, 0x35EFu,
		0x913E0000u, &off));
	/* Mode + guard for xui-copy. */
	bool valid = false;
	CHECK(at_guide_parse_mode("xui-copy\n", 9, &valid) ==
	      AT_GUIDE_XUI_COPY && valid);
	CHECK(at_guide_parse_mode("5", 1, &valid) ==
	      AT_GUIDE_XUI_COPY && valid);
	CHECK_STR(at_guide_mode_name(AT_GUIDE_XUI_COPY), "xui-copy");
	AtGuideGuard g; at_guide_guard_init(&g);
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_XUI_COPY));
	CHECK(g.risky_mode == AT_GUIDE_XUI_COPY);
	AtGuideBootDecision d =
		at_guide_boot_decide(&g, AT_GUIDE_XUI_COPY);
	CHECK(d.strike_added && d.effective == AT_GUIDE_XUI);
	CHECK((g.blacklist_mask & (1u << AT_GUIDE_XUI_COPY)) != 0);
	CHECK(at_guide_install_due(AT_GUIDE_XUI_COPY,
				   AT_GUIDE_SETTLE_MS,
				   AT_GUIDE_TITLE_STABLE_MS, true));
	CHECK(!at_guide_install_due(AT_GUIDE_XUI_COPY, 0,
				    AT_GUIDE_TITLE_STABLE_MS, true));
}

/* Build a synthetic tab scene with the real DATA grammar
 * (v8.21): STRN with btnSystemSettings at sys_name_idx and
 * System Settings at sys_label_idx, System element at
 * seg_off, following-row Position/NavUp tokens pinned. */
static uint32_t make_tab_scene(uint8_t *scene, uint32_t len,
			       uint32_t str_count,
			       uint32_t sys_name_idx,
			       uint32_t sys_label_idx,
			       uint32_t hdr0, uint32_t hdr1,
			       uint32_t child_old,
			       const uint8_t *seg,
			       uint32_t seg_off)
{
	memset(scene, 0, len);
	memcpy(scene, "XUIB", 4);
	scene[0x10] = (uint8_t)(len >> 8);
	scene[0x11] = (uint8_t)len;
	scene[0x13] = 4;
	scene[0x14] = (uint8_t)hdr0;
	scene[0x15] = (uint8_t)hdr1;
	scene[0x16] = (uint8_t)hdr0;
	/* DATA 0xA0, FLOT 0x14, VECT 0x60; STRN fills rest. */
	uint32_t data_size = 0xA0, flot_size = 0x14;
	uint32_t vect_size = 0x60;
	uint32_t strn_size = len - 0x50 - vect_size -
		flot_size - data_size;
	uint32_t offs[4] = {0x50, 0x50 + strn_size,
		0x50 + strn_size + vect_size,
		0x50 + strn_size + vect_size + flot_size};
	uint32_t sizes[4] = {strn_size, vect_size, flot_size,
		data_size};
	const char *secs[4] = {"STRN", "VECT", "FLOT", "DATA"};
	for (int i = 0; i < 4; i++) {
		uint8_t *q = scene + 0x20 + i * 12;
		memcpy(q, secs[i], 4);
		q[4] = (uint8_t)(offs[i] >> 24);
		q[5] = (uint8_t)(offs[i] >> 16);
		q[6] = (uint8_t)(offs[i] >> 8);
		q[7] = (uint8_t)offs[i];
		q[8] = (uint8_t)(sizes[i] >> 24);
		q[9] = (uint8_t)(sizes[i] >> 16);
		q[10] = (uint8_t)(sizes[i] >> 8);
		q[11] = (uint8_t)sizes[i];
	}
	uint8_t *strn = scene + offs[0];
	uint32_t ss = strn_size - 6;
	strn[0] = (uint8_t)(ss >> 24); strn[1] = (uint8_t)(ss >> 16);
	strn[2] = (uint8_t)(ss >> 8); strn[3] = (uint8_t)ss;
	strn[4] = (uint8_t)(str_count >> 8);
	strn[5] = (uint8_t)str_count;
	/* Fillers sized so strings exactly fill STRN. */
	uint32_t fixed = 18 + 16 + 10; /* sys name/label/canvas */
	uint32_t fillers = str_count - 3;
	uint32_t fill_total = (strn_size - 6) - fixed;
	uint32_t each = fill_total / fillers;
	uint32_t pos = 6;
	for (uint32_t i = 0; i < str_count; i++) {
		const char *w = NULL;
		if (i == sys_name_idx) w = "btnSystemSettings";
		else if (i == sys_label_idx) w = "System Settings";
		else if (i == str_count - 1) w = "XuiCanvas";
		if (w) {
			uint32_t l = (uint32_t)strlen(w);
			memcpy(strn + pos, w, l + 1);
			pos += l + 1;
		} else {
			uint32_t l = each - 1;
			if (i == 0)
				l += fill_total - each * fillers;
			memset(strn + pos, 'x', l);
			strn[pos + l] = 0;
			pos += l + 1;
		}
	}
	uint8_t *data = scene + offs[3];
	data[19] = (uint8_t)child_old;
	memcpy(data + seg_off, seg, 18);
	return offs[3];
}

static void test_xuib_row_candidate(void)
{
	static uint8_t scene[0x357];
	static uint8_t out[2048];
	uint32_t olen = 0; bool added = false;
	/* SignedIn System element at DATA+71 (v8.21; v8.20
	 * cloned DATA+87, crossing into Account). */
	static const uint8_t seg_si[18] = {
		14,1,9,15,12,2,4,3,0xF4,0xC2,4,8,15,16,0,0,1,47
	};
	uint32_t doff = make_tab_scene(scene, 0x357, 29, 11, 15,
				       10, 77, 8, seg_si, 71);
	uint8_t *data = scene + doff;
	data[96] = 4; data[100] = 12; /* Account Pos/NavUp */
	data[115] = 5; data[132] = 6; data[150] = 7;
	CHECK(at_guide_xuib_add_tether_row(scene, sizeof scene,
					   out, sizeof out,
					   &olen, &added));
	CHECK(added);
	CHECK(olen == 0x3BEu);
	CHECK(out[0x14] == 11 && out[0x15] == 86 &&
	      out[0x16] == 11);
	uint8_t *odata = out + doff + 73 + 12;
	CHECK(odata[19] == 9); /* scene child count */
	/* Clone at DATA+89: class32 Id30 Pos4 NavUp12
	 * NavDown15 Text31 PressPath33. */
	static const uint8_t clone_si[18] = {
		32,1,9,15,30,2,4,4,0xF4,0xC2,4,12,15,31,0,0,1,33
	};
	CHECK(memcmp(odata + 89, clone_si, 18) == 0);
	/* Following rows: Account Pos5 NavUp30, then 6,7,8. */
	CHECK(odata[83] == 30); /* System NavDown -> clone */
	CHECK(odata[114] == 5 && odata[118] == 30);
	CHECK(odata[133] == 6 && odata[150] == 7 &&
	      odata[168] == 8);
	/* Appended VECT y=224; STRN count 33, strings appended. */
	CHECK(memcmp(odata - 0x14 - 12,
		     "\0\0\0\0\x43\x60\0\0\0\0\0\0", 12) == 0);
	CHECK(out[0x50 + 5] == 33);
	/* Corrupted following token refuses. */
	data[115] = 9;
	CHECK(!at_guide_xuib_add_tether_row(scene, sizeof scene,
					    out, sizeof out,
					    &olen, &added));
	data[115] = 5;
	/* Unknown size refuses; Server-like (no system) copies. */
	CHECK(!at_guide_xuib_add_tether_row(scene, 0x300, out,
					    sizeof out, &olen,
					    &added));
	memcpy(scene + 0x50 + 6, "btnDiagnosticsX", 15);
	/* (first filler overwritten; sys name still present,
	 * so instead break the System element pattern) */
	data[71 + 17] = 46;
	CHECK(!at_guide_xuib_add_tether_row(scene, sizeof scene,
					    out, sizeof out,
					    &olen, &added));

	/* SignedOut System element at DATA+54, size -> 0x32E. */
	static uint8_t scene2[0x2C7];
	static const uint8_t seg_so[18] = {
		10,1,9,15,8,2,4,2,0xF4,0xC2,3,4,11,12,0,0,1,47
	};
	uint32_t doff2 = make_tab_scene(scene2, 0x2C7, 24, 7, 11,
					8, 60, 6, seg_so, 54);
	uint8_t *data2 = scene2 + doff2;
	data2[79] = 3; data2[84] = 8; /* Kinect Pos/NavUp */
	data2[96] = 4; data2[114] = 5;
	CHECK(at_guide_xuib_add_tether_row(scene2, sizeof scene2,
					   out, sizeof out,
					   &olen, &added));
	CHECK(added && olen == 0x32Eu);
	CHECK(out[0x14] == 9 && out[0x15] == 69 &&
	      out[0x16] == 9);
	uint8_t *odata2 = out + doff2 + 73 + 12;
	CHECK(odata2[19] == 7);
	static const uint8_t clone_so[18] = {
		27,1,9,15,25,2,4,3,0xF4,0xC2,3,8,11,26,0,0,1,28
	};
	CHECK(memcmp(odata2 + 72, clone_so, 18) == 0);
	CHECK(odata2[66] == 25); /* System NavDown -> clone */
	CHECK(odata2[97] == 4 && odata2[102] == 25);
	CHECK(odata2[114] == 5 && odata2[132] == 6);
	CHECK(memcmp(odata2 - 0x14 - 12,
		     "\0\0\0\0\x43\x28\0\0\0\0\0\0", 12) == 0);

	/* Panel branding (v8.24): exact STRN replacement. */
	{
		static uint8_t ps[512], po[512];
		const char *strs[5] = {
			"Xbox SmartGlass is available",
			"sharedres://ico_74x_SmartGlassMTag.png",
			"sharedres://XboxSmartGlass_LogoTM.png",
			"labelHeading", "Xbox SmartGlass"
		};
		uint32_t strn_size = 6;
		for (int i = 0; i < 5; i++)
			strn_size += (uint32_t)strlen(strs[i]) + 1;
		uint32_t plen2 = 0x50 + strn_size + 60 + 60 + 12;
		memset(ps, 0, sizeof ps);
		memcpy(ps, "XUIB", 4);
		ps[0x10] = (uint8_t)(plen2 >> 8);
		ps[0x11] = (uint8_t)plen2;
		ps[0x13] = 4;
		const char *secs[4] = {"STRN", "VECT", "FLOT",
				       "DATA"};
		uint32_t offs[4] = {0x50, 0x50 + strn_size,
				    0x50 + strn_size + 60,
				    0x50 + strn_size + 120};
		uint32_t szs[4] = {strn_size, 60, 60, 12};
		for (int i = 0; i < 4; i++) {
			uint8_t *q = ps + 0x20 + i * 12;
			memcpy(q, secs[i], 4);
			q[6] = (uint8_t)(offs[i] >> 8);
			q[7] = (uint8_t)offs[i];
			q[10] = (uint8_t)(szs[i] >> 8);
			q[11] = (uint8_t)szs[i];
		}
		uint8_t *sn = ps + 0x50;
		sn[3] = (uint8_t)(strn_size - 6);
		sn[5] = 5;
		uint32_t pp = 6;
		for (int i = 0; i < 5; i++) {
			memcpy(sn + pp, strs[i],
			       strlen(strs[i]) + 1);
			pp += (uint32_t)strlen(strs[i]) + 1;
		}
		/* VECT[4] = imgTitle pos (156,70,0) BE floats. */
		uint8_t *vc = ps + 0x50 + strn_size + 48;
		memcpy(vc, "\x43\x1c\0\0\x42\x8c\0\0\0\0\0\0", 12);
		/* FLOT[13]=160, FLOT[14]=33 (imgTitle box). */
		uint8_t *fl = ps + 0x50 + strn_size + 60 + 52;
		memcpy(fl, "\x43\x20\0\0\x42\x04\0\0", 8);
		uint32_t olen2 = 0;
		CHECK(at_guide_xuib_brand_panel(ps, plen2, po,
						sizeof po, &olen2));
		/* Whole logo: box widened 160x33 -> 360x46,
		 * centered VECT[4] (156,70) -> (245,64). */
		CHECK(memcmp(po + 0x50 + strn_size - 12 + 48,
			     "\x43\x75\0\0\x42\x80\0\0\0\0\0\0",
			     12) == 0);
		CHECK(memcmp(po + 0x50 + strn_size - 12 + 60 + 52,
			     "\x43\xb4\0\0\x42\x38\0\0", 8) == 0);
		/* -6 heading, imgTitle path kept (xam entry
		 * patched to custom logo), -6 icon = -12. */
		CHECK(olen2 == plen2 - 12);
		CHECK(po[0x11] == (uint8_t)olen2);
		CHECK(memmem(po, olen2, "Tether360\0", 10));
		CHECK(!memmem(po, olen2, "Xbox SmartGlass\0", 16));
		CHECK(!memmem(po, olen2, "SmartGlassMTag", 14));
		/* imgTitle path kept for the xam entry patch. */
		CHECK(memmem(po, olen2,
			     "sharedres://XboxSmartGlass_LogoTM.png",
			     37));
		/* Body prefix string untouched. */
		CHECK(memmem(po, olen2,
			     "Xbox SmartGlass is available", 28));
		/* Missing exact heading refuses. */
		memcpy(sn + pp - 16, "Xbox SmartGlasx", 15);
		CHECK(!at_guide_xuib_brand_panel(ps, plen2, po,
						 sizeof po, &olen2));
	}

	/* In-Guide panel constants (v8.23). */
	CHECK(strcmp(AT_GUIDE_PANEL_SCENE_NAME,
		     "SmartGlassInfo.xur") == 0);
	CHECK(AT_GUIDE_PANEL_SCENE_SIZE == 0x560u);

	/* Mode + guard for xui-row / xui-row-reset. */
	bool valid = false, reset = false;
	CHECK(at_guide_parse_mode("xui-row\n", 8, &valid) ==
	      AT_GUIDE_XUI_ROW && valid);
	CHECK(at_guide_parse_mode("6", 1, &valid) ==
	      AT_GUIDE_XUI_ROW && valid);
	CHECK_STR(at_guide_mode_name(AT_GUIDE_XUI_ROW), "xui-row");
	CHECK(at_guide_parse_mode_ex("xui-row-reset\n", 14,
				     &valid, &reset) ==
	      AT_GUIDE_XUI_ROW && valid && reset);
	CHECK(at_guide_parse_mode_ex("xui-row-resetx", 14,
				     &valid, &reset) ==
	      AT_GUIDE_OFF && !valid && !reset);
	CHECK(at_guide_parse_mode_ex("xui-row", 7,
				     &valid, &reset) ==
	      AT_GUIDE_XUI_ROW && valid && !reset);
	AtGuideGuard g; at_guide_guard_init(&g);
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_XUI_ROW));
	AtGuideBootDecision d =
		at_guide_boot_decide(&g, AT_GUIDE_XUI_ROW);
	CHECK(d.strike_added && d.effective == AT_GUIDE_XUI_COPY);
	CHECK((g.blacklist_mask & (1u << AT_GUIDE_XUI_ROW)) != 0);
	/* Plain xui-row stays downgraded by blacklist 0x40. */
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_XUI_ROW, false);
	CHECK(d.effective == AT_GUIDE_XUI_COPY &&
	      !d.guard_reset_applied);
	/* xui-row-reset clears strikes + blacklist. */
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_XUI_ROW, true);
	CHECK(d.effective == AT_GUIDE_XUI_ROW &&
	      d.guard_reset_applied && g.strikes == 0 &&
	      g.blacklist_mask == 0);
	/* Reset bit does not lift a different mode. */
	g.strikes = 1; g.blacklist_mask = 1u << AT_GUIDE_XUI_ROW;
	d = at_guide_boot_decide_ex(&g, AT_GUIDE_XUI_COPY, true);
	CHECK(!d.guard_reset_applied && g.strikes == 1 &&
	      g.blacklist_mask != 0);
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
	test_settings_target();
	test_probe_v2_slots();
	test_probe_v2_tracker_markers();
	test_xui_probe();
	test_xuiz_copy_probe();
	test_xuib_row_candidate();
	printf("test_guide: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
