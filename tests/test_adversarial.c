// SPDX-License-Identifier: GPL-3.0-or-later
// Adversarial host tests (Track 4, v8 Guide spike): corruption /
// torn-state / honesty cases for the pure layers the Guide row +
// panel will reuse (netstack_core guard parsing, status derive +
// guide line, ui_model freshness/menu/cmd notice).
//
// Wired into the Makefile `test` target (v8.1-guide
// integration). Checks marked CHARACTERIZATION pin current
// behaviour that the adversarial report flags as a hole and
// that is still open; fixed holes were flipped, not deleted.
// Remaining unimplemented spec (snapshot double-buffer) is
// in the #if 0 block at the bottom.
#include <stdio.h>
#include <string.h>
#include "../plugin/src/netstack_core.h"
#include "../plugin/src/status.h"
#include "../plugin/src/ui_model.h"
#include "../plugin/src/guide.h"

static int checks, failures;
#define CHECK(cond) do { checks++; if (!(cond)) { \
	failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
} } while (0)
#define CHECK_STR(got, want) do { checks++; \
	if (strcmp((got), (want)) != 0) { failures++; \
		printf("FAIL %s:%d \"%s\" != \"%s\"\n", __FILE__, \
		       __LINE__, (got), (want)); } } while (0)
#define CHECK_HAS(hay, needle) do { checks++; \
	if (!strstr((hay), (needle))) { failures++; \
		printf("FAIL %s:%d \"%s\" lacks \"%s\"\n", __FILE__, \
		       __LINE__, (hay), (needle)); } } while (0)

/* ---- guard-file corruption (blacklist / strikes / marker) ---- */
static void test_guard_corruption(void)
{
	uint32_t inf, bl, dn;
	const char *s;

	/* Torn blacklist value: parse fails -> bit silently lost.
	 * CHARACTERIZATION: a freeze-torn detour-state write can
	 * resurrect a blacklisted hook next boot. Guide state
	 * needs a checksum or fail-closed parse, not this. */
	s = "v2 inflight=10 blacklist=0x done=0x3FF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(bl == 0 && dn == 0x3FF);

	/* Duplicate keys: last wins (shell OR-merges across dirs,
	 * so a stale copy in another dir also wins for masks). */
	s = "v2 inflight=3 blacklist=0x001 blacklist=0x002 done=0x000\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == 3 && bl == 0x002);

	/* Overflow clamps then masks: garbage cannot set bits
	 * outside the 10 detour positions. */
	s = "v2 inflight=99 blacklist=999999999 done=0xFFFFFF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == AT_NS_STAGEA_NONE);
	CHECK((bl & ~0x3FFu) == 0 && (dn & ~0x3FFu) == 0);
	CHECK((dn & bl) == 0); /* done never overlaps blacklist */

	/* Wrong version tag / embedded keys without tag: ignored. */
	s = "v9 inflight=1 blacklist=0x3FF done=0x3FF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(inf == AT_NS_STAGEA_NONE && bl == 0 && dn == 0);
	s = "v2x inflight=1 blacklist=0x3FF done=0x3FF\n";
	at_ns_detour_state_parse(s, (uint32_t)strlen(s), &inf, &bl, &dn);
	CHECK(bl == 0 && dn == 0);

	/* Strikes: junk fails closed to safe mode, huge clamps. */
	CHECK(at_ns_parse_strikes("-1", 2, true) == 2);
	CHECK(at_ns_parse_strikes("+1", 2, true) == 2);
	CHECK(at_ns_parse_strikes("999", 3, true) == 99);
	CHECK(at_ns_parse_strikes(" 2junk", 6, true) == 2);
	/* CHARACTERIZATION (hole): an existing but empty/torn
	 * strikes file reads as 0 strikes, erasing history. A
	 * Guide strikes file must treat exists-but-empty as
	 * corrupt (>= 2), like junk. */
	CHECK(at_ns_parse_strikes("", 0, true) == 0);
	CHECK(at_ns_parse_strikes(" \n", 2, true) == 0);

	/* Marker: torn RISKY is not risky (write must be verified
	 * by re-read before the risky step, as ns_risky_begin
	 * does); exact EOF token counts. */
	CHECK(at_ns_marker_state("RIS", 3) == 0);
	CHECK(at_ns_marker_state("RISKY", 5) == 1);
	CHECK(at_ns_marker_state(" CLEAR risky", 12) == 0);
}

/* ---- install timing: profile-cache / title-stable gate ---- */
static void test_install_timing(void)
{
	/* Stage C gate: settle + title stable, wrap-safe. */
	CHECK(!at_ns_stagec_install_due(0, 29999, 60000));
	CHECK(!at_ns_stagec_install_due(0, 30000, 9999));
	CHECK(at_ns_stagec_install_due(0, 30000, 10000));
	CHECK(at_ns_stagec_install_due(0xFFFFF000u, 26000, 10000));
	/* CHARACTERIZATION (hole for Guide): at the 90 s cap the
	 * gate opens even with the title never stable -- i.e.
	 * possibly mid title-load / Aurora profile-cache, the v3
	 * freeze shape. Guide patching must NOT inherit the cap:
	 * no stable title + no Guide-open signal = no patch. */
	CHECK(at_ns_stagec_install_due(0, 90000, 0));

	/* Auto-revert clock: verified disarms, wrap-safe. */
	CHECK(at_ns_revert_due(0, 120000, false));
	CHECK(!at_ns_revert_due(0, 120000, true));
	CHECK(at_ns_revert_due(0xFFFFF000u, 115904, false));
}

/* ---- status honesty: derive + guide line + wizard ---- */
static AtStatusFacts online_facts(void)
{
	AtStatusFacts f;
	memset(&f, 0, sizeof f);
	f.now_ms = 200000;
	f.device_present = true;
	f.config_done = true;
	f.rndis_found = true;
	f.rndis_ready = true;
	f.dhcp_state = 4;
	f.gw_mac_known = true;
	f.ping_seen = true;
	f.ping_last_ms = 199000;
	f.link_ready = true;
	f.phone_fresh = true;
	f.plugin_ip = 0x0A141E18u;
	f.dhcp_ack_seen = true;
	f.dhcp_ack_ms = 100000;
	f.dhcp_lease_s = 3600;
	f.forwarding_enabled = true;
	f.forwarding_active = true;
	f.stage = 3;
	return f;
}

static void test_status_honesty(void)
{
	AtStatusFacts f = online_facts();
	AtStatusReason r;
	AtStatusSnapshot s;
	AtUiMainScreen m;
	char buf[128];

	CHECK(at_status_derive_state(&f, &r) == AT_STATUS_ONLINE);

	/* Phone unplug while panel open: NO_PHONE wins over every
	 * error latch, so the panel can never keep showing a
	 * wedged-USB error for a phone that is gone. */
	f.device_present = false;
	f.tx_dead = true;
	f.error = AT_STATUS_REASON_DHCP_FAILED;
	CHECK(at_status_derive_state(&f, &r) == AT_STATUS_NO_PHONE);

	/* Tethering toggled off (re-enumerate, no RNDIS). */
	f = online_facts();
	f.rndis_found = false;
	CHECK(at_status_derive_state(&f, &r) ==
	      AT_STATUS_TETHERING_OFF);

	/* CHARACTERIZATION (hardware-proven hole, v8-ui-flowB.log
	 * 807/809 + 1189): boot-guard-disabled and auto-reverted
	 * are not facts at all. Phone link healthy + forwarding
	 * dead still derives ONLINE, and with forwarding_enabled
	 * computed as stage==3 && !user_off (shell ui_poll) the
	 * wizard says "not active yet" forever and the menu
	 * offers an enabled "turn Tether360 off" whose counterpart
	 * "on" is then rejected. Fix = publish a forwarding_state
	 * (active/user-off/boot-disabled/safe/reverted/failed)
	 * and derive menu/wizard/guide-line from it. */
	memset(&s, 0, sizeof s);
	s.state = AT_STATUS_ONLINE;
	s.stage = 3;
	s.forwarding_enabled = true;
	s.forwarding_active = false; /* reverted / boot-disabled */
	s.down_bps = 0;
	s.up_bps = 0;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.state_word, "ONLINE");
	CHECK_STR(m.wizard, "phone online - forwarding not active yet");
	CHECK_STR(m.menu_label[2], "turn Tether360 off");
	CHECK(m.menu_enabled[2]);
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Online - 0 b/s down, 0 b/s up");

	/* Same shape with forwarding_enabled false (boot guard):
	 * menu offers enabled "turn Tether360 on" that the plugin
	 * must reject (log seq 1 and 3). */
	s.forwarding_enabled = false;
	at_ui_build_main(&s, false, 2, &m);
	CHECK_STR(m.menu_label[2], "turn Tether360 on");
	CHECK(m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, false, 2) ==
	      AT_UI_ACTION_FORWARDING_ON);
	/* With the forwarding_blocked fact published (shell
	 * ui_forwarding_blocked), the menu disables turn-on. */
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_GUARD;
	at_ui_build_main(&s, false, 2, &m);
	CHECK(!m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, false, 2) == AT_UI_ACTION_NONE);
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_NONE;

	/* Rejected turn-on notice names the real remedy
	 * (reboot), not the phone cable (fixed). */
	s.last_cmd_seq = 7;
	s.last_cmd = AT_STATUS_CMD_FORWARDING_ON;
	s.last_cmd_result = AT_STATUS_CMD_RESULT_REJECTED;
	CHECK(at_ui_format_cmd_notice(&s, 7, buf, sizeof buf) > 0);
	CHECK_HAS(buf, "reboot");

	/* Guide line truncation is NUL-safe at tiny caps. */
	s.state = AT_STATUS_ONLINE;
	s.forwarding_enabled = true;
	{
		char tiny[8];
		uint32_t n = at_status_format_guide_line(
			&s, tiny, sizeof tiny);
		CHECK(n == sizeof tiny - 1 && tiny[n] == '\0');
		CHECK(at_status_format_guide_line(&s, tiny, 0) == 0);
	}
	/* NULL snapshot is safe and honest (P1). */
	CHECK(at_status_format_guide_line(NULL, buf, sizeof buf) > 0);
	CHECK_HAS(buf, "No status");
	CHECK(at_status_format_guide_line(NULL, buf, 0) == 0);
}

/* ---- freshness / torn + stale panel data ---- */
static void test_freshness(void)
{
	AtUiFreshness fr;
	AtStatusSnapshot s;
	memset(&s, 0, sizeof s);
	s.boot_id = 42;
	s.seq = 0xFFFFFFFEu;

	at_ui_freshness_init(&fr);
	/* First sighting is stale until seq advances in-boot. */
	CHECK(at_ui_freshness_update(&fr, &s, 1000));
	/* Seq wrap advance counts as fresh. */
	s.seq = 1;
	CHECK(!at_ui_freshness_update(&fr, &s, 2000));
	/* v8.2: past suspect is not stale; stale needs
	 * age >8 s AND >=3 no-advance polls. */
	CHECK(at_ui_freshness_view(&fr, 2000 + AT_UI_SUSPECT_MS) ==
	      AT_UI_VIEW_FRESH);
	CHECK(at_ui_freshness_view(&fr, 2001 + AT_UI_SUSPECT_MS) ==
	      AT_UI_VIEW_SUSPECT);
	CHECK(!at_ui_freshness_stale(&fr, 2001 + AT_UI_STALE_MS));
	CHECK(at_ui_freshness_poll(&fr, 2001 + AT_UI_STALE_MS) ==
	      AT_UI_VIEW_SUSPECT);
	CHECK(at_ui_freshness_poll(&fr, 2101 + AT_UI_STALE_MS) ==
	      AT_UI_VIEW_SUSPECT);
	CHECK(at_ui_freshness_poll(&fr, 2201 + AT_UI_STALE_MS) ==
	      AT_UI_VIEW_STALE);
	CHECK(fr.stale_enters == 1);
	/* Backwards seq (older copy / torn republish): no advance. */
	s.seq = 0;
	/* Backwards copy does not exit latched STALE. */
	CHECK(at_ui_freshness_update(&fr, &s, 9000));
	/* New boot: stale until its seq advances; previous boot
	 * reappearing never becomes fresh. */
	s.boot_id = 43;
	s.seq = 5;
	CHECK(at_ui_freshness_update(&fr, &s, 10000));
	s.seq = 6;
	CHECK(!at_ui_freshness_update(&fr, &s, 11000));
	s.boot_id = 42;
	s.seq = 999;
	/* CHARACTERIZATION (hole): previous-boot copy reappearing
	 * within AT_UI_STALE_MS of the last advance reports NOT
	 * stale, and Manager replaces g_snap before calling this
	 * (read_status only guards same-boot regression), so the
	 * old boot renders live and its boot_id goes into the
	 * next command. Fix: prev-boot sighting forces stale. */
	CHECK(!at_ui_freshness_update(&fr, &s, 12000));
	CHECK(!at_ui_freshness_stale(&fr, 12000));

	/* Stale panel: only Details stays enabled; commands are
	 * unreachable from the menu mapping. */
	{
		AtUiMainScreen m;
		memset(&s, 0, sizeof s);
		s.state = AT_STATUS_ONLINE;
		s.stage = 3;
		s.forwarding_enabled = true;
		at_ui_build_main(&s, true, 0, &m);
		CHECK(!m.menu_enabled[0] && m.menu_enabled[1] &&
		      !m.menu_enabled[2]);
		CHECK(at_ui_menu_action(&s, true, 0) ==
		      AT_UI_ACTION_NONE);
		CHECK(at_ui_menu_action(&s, true, 2) ==
		      AT_UI_ACTION_NONE);
		CHECK(at_ui_menu_action(&s, false, 99) ==
		      AT_UI_ACTION_NONE);
	}
	CHECK(at_ui_menu_move(0, -1) == AT_UI_MENU_COUNT - 1);
	CHECK(at_ui_menu_move(AT_UI_MENU_COUNT - 1, 1) == 0);
}

/* ---- command dedupe / replay (panel-issued commands) ---- */
static void test_cmd_dedupe(void)
{
	AtStatusCommandRequest q;
	memset(&q, 0, sizeof q);
	q.cmd = AT_STATUS_CMD_FORWARDING_OFF;
	q.boot_id = 42;
	q.seq = 5;
	CHECK(at_status_cmd_is_new(&q, 42, 4));
	CHECK(!at_status_cmd_is_new(&q, 42, 5)); /* replay */
	CHECK(!at_status_cmd_is_new(&q, 43, 4)); /* other boot */
	q.seq = 0; /* wrap: 0 is newer than 0xFFFFFFFF */
	CHECK(at_status_cmd_is_new(&q, 42, 0xFFFFFFFFu));
	q.cmd = AT_STATUS_CMD_NONE;
	CHECK(!at_status_cmd_is_new(&q, 42, 0));
	CHECK(!at_status_cmd_is_new(NULL, 42, 0));
}

/* ---- Guide pure layer (guide.c, landed during this audit) ---- */
static void test_guide_adversarial(void)
{
	AtGuideRefuseReason rr;
	AtGuideGuard g;
	const char *s;

	/* Mode parse fails closed. */
	bool valid = true;
	CHECK(at_guide_parse_mode("panelx", 6, &valid) ==
	      AT_GUIDE_OFF && !valid);
	CHECK(at_guide_parse_mode("pan", 3, &valid) == AT_GUIDE_OFF);
	CHECK(at_guide_parse_mode("\xEF\xBB\xBFpanel", 8, &valid) ==
	      AT_GUIDE_OFF);
	CHECK(at_guide_parse_mode(" PANEL\r\n", 8, &valid) ==
	      AT_GUIDE_PANEL && valid);

	/* Guard parse is fail-closed (P1 fixed): torn
	 * header+end, duplicate keys, trailing content and
	 * unknown keys all reject; shell fails closed OFF. */
	s = "anytether_guide_guard=1\nend=1\n";
	CHECK(!at_guide_guard_parse(s, (uint32_t)strlen(s), &g));
	s = "anytether_guide_guard=1\nstrikes=0\nblacklist=12\n"
	    "blacklist=0\nrisky=0\nexercised=0\nend=1\n";
	CHECK(!at_guide_guard_parse(s, (uint32_t)strlen(s), &g));
	s = "anytether_guide_guard=1\nstrikes=0\nblacklist=0\n"
	    "risky=0\nexercised=0\nend=1\nstrikes=0\n";
	CHECK(!at_guide_guard_parse(s, (uint32_t)strlen(s), &g));
	s = "anytether_guide_guard=1\nnote=hello\nend=1\n";
	CHECK(!at_guide_guard_parse(s, (uint32_t)strlen(s), &g));
	/* Exercised gate (P0-1 fixed): time alone never clears. */
	at_guide_guard_init(&g);
	CHECK(at_guide_guard_begin_risky(&g, AT_GUIDE_PANEL));
	CHECK(!at_guide_guard_clear_due(&g, AT_GUIDE_PANEL,
					3600000, 3600000));
	CHECK(at_guide_guard_mark_exercised(&g, AT_GUIDE_PANEL));
	CHECK(at_guide_guard_clear_due(&g, AT_GUIDE_PANEL,
				       60000, 10000));

	/* Panel freeze blacklists panel only; next boot downgrades
	 * to row, re-arming the same hooks that may have frozen.
	 * Row freeze blacklists row+panel, downgrades to probe. */
	at_guide_guard_init(&g);
	g.risky_mode = AT_GUIDE_PANEL;
	AtGuideBootDecision d = at_guide_boot_decide(&g, AT_GUIDE_PANEL);
	CHECK(d.strike_added && d.effective == AT_GUIDE_ROW);
	at_guide_guard_init(&g);
	g.risky_mode = AT_GUIDE_ROW;
	d = at_guide_boot_decide(&g, AT_GUIDE_PANEL);
	CHECK(d.effective == AT_GUIDE_PROBE);
	/* Safe mode also kills probe diagnostics. */
	at_guide_guard_init(&g);
	g.strikes = AT_GUIDE_MAX_STRIKES;
	d = at_guide_boot_decide(&g, AT_GUIDE_PROBE);
	CHECK(d.safe_mode && d.effective == AT_GUIDE_OFF);

	/* Install gate: no cap override (good), but probe is due
	 * with no title at all (shell must still prove hud is
	 * loaded/mapped before scanning it). */
	CHECK(!at_guide_install_due(AT_GUIDE_PANEL, 3600000, 0, true));
	CHECK(!at_guide_install_due(AT_GUIDE_PANEL, 3600000, 60000,
				    false));
	CHECK(at_guide_install_due(AT_GUIDE_PROBE, 60000, 0, false));

	/* Chain decision (P0-2 fixed): plausible pointers,
	 * title/kernel targets, unresolved stock and unknown
	 * image sizes all REFUSE without import proof. */
	CHECK(at_guide_chain_decide(0x82000000u, 0x81700000u,
				    0x913E0000u, 0x100000u,
				    0x81600000u, 0x200000u, NULL,
				    &rr) == AT_GUIDE_CHAIN_REFUSE);
	CHECK(at_guide_chain_decide(AT_GUIDE_VDSWAP_ADDR, 0x81700000u,
				    0x913E0000u, 0x100000u,
				    0x81600000u, 0x200000u, NULL,
				    &rr) == AT_GUIDE_CHAIN_REFUSE);
	CHECK(at_guide_chain_decide(0x91D00000u, 0,
				    0x913E0000u, 0x100000u,
				    0x81600000u, 0x200000u, NULL,
				    &rr) == AT_GUIDE_CHAIN_REFUSE &&
	      rr == AT_GUIDE_REFUSE_NO_STOCK);
	CHECK(at_guide_chain_decide(0x913E1000u, 0x81700000u,
				    0x913E0000u, 0,
				    0x81600000u, 0, NULL, &rr) ==
	      AT_GUIDE_CHAIN_REFUSE &&
	      rr == AT_GUIDE_REFUSE_NO_IMAGE);
	CHECK(at_guide_chain_decide(0x91000000u, 0x81700000u,
				    0x913E0000u, 0x100000u,
				    0x81600000u, 0x200000u, NULL,
				    &rr) == AT_GUIDE_CHAIN_REFUSE &&
	      rr == AT_GUIDE_REFUSE_FOREIGN_UNPROVEN);
	/* Defences present: self / xam-other / null / unaligned. */
	CHECK(at_guide_chain_decide(AT_GUIDE_OWN_BASE + 0x1000u,
				    0x81700000u, 0x913E0000u,
				    0x100000u, 0x81600000u,
				    0x200000u, NULL, &rr) ==
	      AT_GUIDE_CHAIN_REFUSE && rr == AT_GUIDE_REFUSE_SELF);
	CHECK(at_guide_chain_decide(0x81601000u, 0x81700000u,
				    0x913E0000u, 0x100000u,
				    0x81600000u, 0x200000u, NULL,
				    &rr) == AT_GUIDE_CHAIN_REFUSE &&
	      rr == AT_GUIDE_REFUSE_XAM_OTHER);

	/* Suppress gate (P0-3 fixed): unpinned signature never
	 * suppresses, even panel + Guide-open + xam@421. */
	{
		AtGuideSuppressContext ctx;
		AtGuideSuppressReason sr;
		memset(&ctx, 0, sizeof ctx);
		ctx.mode = AT_GUIDE_PANEL;
		ctx.ordinal = AT_GUIDE_ORD_WMC_FALLBACK;
		ctx.guide_ui_active = true;
		ctx.caller = 0x913E5000u;
		ctx.signature = at_guide_default_signature();
		CHECK(!at_guide_suppress_decide(&ctx, &sr));
		CHECK(sr == AT_GUIDE_SUPPRESS_UNPINNED);
		ctx.mode = AT_GUIDE_ROW;
		CHECK(!at_guide_suppress_decide(&ctx, &sr));
	}

	/* Scan (P1 fixed): kernel-import thunk is not foreign;
	 * watched slot word in data still counts unattributed. */
	{
		uint32_t words[8];
		uint32_t watch[AT_GUIDE_WATCH_COUNT] = {
			0x81700000u, 0, 0
		};
		AtGuideScan sc;
		words[0] = 0x3D60800Cu;
		words[1] = 0x616B8B90u;
		words[2] = 0x7D6903A6u;
		words[3] = 0x4E800420u;
		words[4] = 0x81700000u; /* data word == watch */
		words[5] = words[6] = words[7] = 0;
		at_guide_scan_image(words, 8, watch, 0x913E0000u,
				    0x80000u, 0x81600000u,
				    0x100000u, &sc);
		CHECK(sc.foreign_total == 0 &&
		      sc.kernel_thunk_total == 1 &&
		      sc.slot_count[0] == 1);
		CHECK(sc.site_count[0] == 0);
	}

	/* Panel (P0-4 + X gate fixed): X obeys menu enable
	 * (stage 0 emits nothing); Guide-close/timeout exist;
	 * phone-gone closes, tethering-off does not. */
	{
		AtGuidePanel p;
		AtStatusSnapshot snap;
		memset(&snap, 0, sizeof snap);
		snap.state = AT_STATUS_ONLINE;
		snap.stage = 0;
		snap.forwarding_enabled = false;
		at_guide_panel_init(&p);
		CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X,
					    &snap, false) ==
		      AT_GUIDE_ACT_NONE); /* closed: ignored */
		at_guide_panel_open(&p);
		CHECK(at_guide_panel_button(&p, AT_GUIDE_BTN_X,
					    &snap, false) ==
		      AT_GUIDE_ACT_NONE); /* stage 0: gated */
		CHECK(at_guide_panel_guard(&p, true, false) ==
		      AT_GUIDE_ACT_NONE); /* tethering off: stays */
		CHECK(at_guide_panel_guard(&p, false, false) ==
		      AT_GUIDE_ACT_CLOSE); /* unplug: closes */
		CHECK(p.last_close == AT_GUIDE_CLOSE_PHONE_GONE);
		at_guide_panel_open(&p);
		CHECK(at_guide_panel_guard(&p, true, true) ==
		      AT_GUIDE_ACT_CLOSE); /* title switch */
		CHECK(p.last_close == AT_GUIDE_CLOSE_TITLE);
	}
	/* Guide-close + timeout (P0-4). */
	{
		AtGuidePanel p;
		at_guide_panel_init(&p);
		at_guide_panel_open_at(&p, 1000);
		CHECK(at_guide_panel_tick(&p, 2000, true, false,
					  true) == AT_GUIDE_ACT_NONE);
		CHECK(at_guide_panel_tick(&p, 3000, true, false,
					  false) == AT_GUIDE_ACT_CLOSE);
		CHECK(p.last_close == AT_GUIDE_CLOSE_GUIDE);
		at_guide_panel_open_at(&p, 1000);
		CHECK(at_guide_panel_tick(&p, 1000 + 60000, true,
					  false, true) ==
		      AT_GUIDE_ACT_CLOSE);
		CHECK(p.last_close == AT_GUIDE_CLOSE_TIMEOUT);
	}
	/* DHCP ACK verified credit: ACK+delivered+release only. */
	CHECK(at_ns_dhcp_ack_credit(5, true, true, false));
	CHECK(!at_ns_dhcp_ack_credit(2, true, true, false));
	CHECK(!at_ns_dhcp_ack_credit(6, true, true, false));
	CHECK(!at_ns_dhcp_ack_credit(5, false, true, false));
	CHECK(!at_ns_dhcp_ack_credit(5, true, false, false));
	CHECK(!at_ns_dhcp_ack_credit(5, true, true, true));
	/* v8: OFFER path credit, but force-revert proof intact */
	CHECK(at_ns_dhcp_path_credit(2, true, true, false));
	CHECK(!at_ns_dhcp_path_credit(2, true, true, true));
	CHECK(!at_ns_dhcp_path_credit(2, true, false, false));
	CHECK(at_ns_revert_clock_runs(false, false, true));
	CHECK(at_ns_revert_due(0, 120000, false)); /* force path reverts */
	/* P1: zero-delivery OFFER extends, never verifies;
	 * delivered OFFER/ACK verifies; force never does. */
	CHECK(!at_ns_dhcp_verified_credit(2, true, false, true, false));
	CHECK(at_ns_dhcp_verified_credit(2, true, true, true, false));
	CHECK(!at_ns_dhcp_verified_credit(5, true, true, true, true));
	/* P1: pinned signature + no overlay/input = chain. */
	CHECK(!at_guide_panel_open_gate(AT_GUIDE_PANEL, true, true,
					false, false, NULL));
	CHECK(at_guide_panel_open_gate(AT_GUIDE_PANEL, true, true,
				       true, true, NULL));
}

int main(void)
{
	test_guard_corruption();
	test_install_timing();
	test_status_honesty();
	test_freshness();
	test_cmd_dedupe();
	test_guide_adversarial();
	printf("test_adversarial: %d checks, %d failures\n",
	       checks, failures);
	return failures ? 1 : 0;
}

#if 0
/* ---- Guide spike pure-layer specs (mostly implemented in
 * guide.c + test_guide.c; snapshot double-buffer remains) ----
 *
 * 1. Mode flag parse: at_guide_mode_parse(buf, len) ->
 *    OFF/PROBE/ROW/PANEL. Absent/empty/junk/"panelx"/
 *    "row\npanel"/BOM/overlong -> OFF (never PROBE, never
 *    PANEL). " probe\n", "ROW", "panel\r\n" accepted. A torn
 *    write ("pan") -> OFF. Mode can only escalate at boot:
 *    parse once, latch; editing the file mid-boot (FTP) must
 *    not arm hooks (test the latch in shell, parse here).
 *
 * 2. IAT slot classify: at_guide_slot_classify(expected_xam,
 *    actual, own_hook, peer_lo, peer_hi) ->
 *    STOCK (actual == expected: may hook, chain = expected) /
 *    OURS (actual == own_hook: already installed, no-op) /
 *    FOREIGN (anything else, incl. PeerSlop/Aurora/Nova range
 *    and NULL/unmapped: refuse + log, never clobber; chaining
 *    a foreign hook only if its identity is proven, which a
 *    bare address cannot prove). NULL expected (ordinal
 *    resolve failed) -> FOREIGN/refuse. This is the
 *    double-hook and already-hooked defence; console-only
 *    part is obtaining truthful expected/actual values.
 *
 * 3. Panel state machine: at_guide_panel_event(state, event)
 *    with events OPEN, CLOSE_B, GUIDE_CLOSE, TITLE_SWITCH,
 *    PHONE_LOST, TETHERING_OFF, CMD_DONE, TIMEOUT. Invariants:
 *    TITLE_SWITCH / GUIDE_CLOSE / TIMEOUT from any open state
 *    -> CLOSED with input released and no command emitted;
 *    PHONE_LOST while open -> stays open showing NO PHONE,
 *    menu commands disabled except Details/Close; a command
 *    press is emitted at most once per press (edge, not
 *    level) and never while a previous command is unacked or
 *    teardown/auto-revert is in flight (event CMD_BUSY ->
 *    notice, no emit). Reopen after title switch starts at
 *    selection 0 with fresh status, never the pre-switch
 *    snapshot.
 *
 * 4. Input swallow decision: at_guide_input_decide(panel_open,
 *    buttons) -> mask to swallow. Closed -> 0 (game input
 *    untouched, flag-off byte behaviour). Open -> D-Pad/A/B/Y
 *    only; Guide button, triggers, sticks, Start/Back never
 *    swallowed. Held-button across open/close must not leak
 *    an A press into the game on close or into the panel on
 *    open (edge detection seeded from current state at open).
 *
 * 5. Status snapshot for panel: double-buffer publish with
 *    seq; reader accepts only even/stable seq, else keeps
 *    last good and marks stale after AT_UI_STALE_MS. Torn
 *    mid-write snapshot (odd seq, half-updated IPs) is never
 *    rendered. forwarding_state (see honesty test) is part
 *    of the snapshot, so reverted/boot-disabled render as
 *    such in row line, wizard, menu enable and guide line.
 */
#endif
