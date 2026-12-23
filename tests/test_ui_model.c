// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for plugin/src/ui_model.c (v8 Metro panel mapping).
#include <stdio.h>
#include <string.h>
#include "../plugin/src/ui_model.h"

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

static AtStatusSnapshot snap_online(void)
{
	AtStatusSnapshot s;
	memset(&s, 0, sizeof s);
	s.seq = 42;
	s.boot_id = 777;
	s.state = AT_STATUS_ONLINE;
	strcpy(s.phone_name, "Samsung phone");
	s.vid = 0x04E8;
	s.pid = 0x6864;
	s.mac[0] = 0x02; s.mac[5] = 0x55;
	s.plugin_ip = (10u << 24) | (109u << 16) | (117u << 8) | 24u;
	s.title_phone_ip = (10u << 24) | (109u << 16) | (117u << 8) | 11u;
	s.title_ip = (192u << 24) | (168u << 16) | (1u << 8) | 213u;
	s.gateway = (10u << 24) | (109u << 16) | (117u << 8) | 1u;
	s.dns = s.gateway;
	s.lease_remaining_s = 3500;
	s.ping_gw_ms = 3;
	s.ping_internet_ms = -1;
	s.down_bytes = 1500000000ull;
	s.up_bytes = 1234567ull;
	s.down_bps = 12400000u;
	s.up_bps = 1200000u;
	s.nat_sessions = 17;
	s.uptime_s = 3723;
	s.reconnects = 1;
	s.forwarding_enabled = true;
	s.forwarding_active = true;
	s.stage = 3;
	return s;
}

int main(void)
{
	AtUiMainScreen m;
	AtUiDetailsScreen d;
	AtStatusSnapshot s = snap_online();
	char buf[128];

	/* Online main panel: exact approved layout content. */
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.title, "tether360");
	CHECK_STR(m.state_word, "ONLINE");
	CHECK(!m.state_is_error);
	CHECK_STR(m.wizard, "online through your phone");
	CHECK_STR(m.phone_name, "Samsung phone");
	CHECK_STR(m.phone_line2, "xbox phone 10.109.117.11");
	CHECK_STR(m.phone_line3, "plugin 10.109.117.24");
	CHECK_STR(m.phone_line4, "phone gw 10.109.117.1");
	CHECK_STR(m.download_value, "12.4 Mb/s");
	CHECK_HAS(m.download_sub, "download - ");
	CHECK_HAS(m.download_sub, "this session");
	CHECK_STR(m.upload_value, "1.2 Mb/s");
	CHECK_STR(m.upload_sub, "upload - ping 3 ms");
	CHECK_STR(m.menu_label[0], "reconnect");
	CHECK_STR(m.menu_label[1], "connection details");
	CHECK_STR(m.menu_label[2], "turn anytether off");
	CHECK(m.menu_enabled[0] && m.menu_enabled[1] &&
	      m.menu_enabled[2]);
	CHECK_HAS(m.footer, "A");
	CHECK_HAS(m.footer, "select");
	CHECK_HAS(m.footer, "B");
	CHECK_HAS(m.footer, "back");
	CHECK_HAS(m.footer, "Y");
	CHECK_HAS(m.footer, "details");
	CHECK(at_ui_menu_action(&s, false, 0) ==
	      AT_UI_ACTION_RECONNECT);
	CHECK(at_ui_menu_action(&s, false, 1) ==
	      AT_UI_ACTION_DETAILS);
	CHECK(at_ui_menu_action(&s, false, 2) ==
	      AT_UI_ACTION_FORWARDING_OFF);
	CHECK(at_ui_action_command(AT_UI_ACTION_RECONNECT) ==
	      AT_STATUS_CMD_RECONNECT);
	CHECK(at_ui_action_command(AT_UI_ACTION_DETAILS) ==
	      AT_STATUS_CMD_NONE);
	CHECK(at_ui_action_command(AT_UI_ACTION_FORWARDING_OFF) ==
	      AT_STATUS_CMD_FORWARDING_OFF);
	CHECK(at_ui_action_command(AT_UI_ACTION_FORWARDING_ON) ==
	      AT_STATUS_CMD_FORWARDING_ON);

	/* Forwarding off: label flips, wizard honest. */
	s.forwarding_enabled = false;
	s.forwarding_active = false;
	s.title_phone_ip = 0;
	at_ui_build_main(&s, false, 2, &m);
	CHECK_STR(m.menu_label[2], "turn anytether on");
	CHECK_STR(m.wizard, "phone online - forwarding is off");
	CHECK_STR(m.phone_line2, "xbox LAN 192.168.1.213");
	CHECK_STR(m.phone_line3, "plugin 10.109.117.24");
	CHECK_STR(m.phone_line4, "phone gw 10.109.117.1");
	CHECK(at_ui_menu_action(&s, false, 2) ==
	      AT_UI_ACTION_FORWARDING_ON);
	s = snap_online();
	s.forwarding_active = false;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.wizard,
		  "online - the xbox has its own phone address");
	s.title_phone_ip = 0;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.wizard,
		  "phone online - forwarding not active yet");
	/* Active but unverified, no title phone IP (sitting in
	 * Manager): must not promise online-through-phone. */
	s.forwarding_active = true;
	s.diag.verified_inbound = false;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.wizard,
		  "phone online - xbox connection not verified yet");
	s.diag.verified_inbound = true;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.wizard, "online through your phone");
	/* User off outranks lingering title_phone_ip. */
	s.forwarding_enabled = false;
	s.forwarding_active = false;
	s.title_phone_ip = (10u << 24) | (109u << 16) |
			   (117u << 8) | 11u;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.wizard, "phone online - forwarding is off");

	/* No phone / tethering off / connecting / error wizard. */
	s = snap_online();
	s.state = AT_STATUS_NO_PHONE;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.state_word, "NO PHONE");
	CHECK_HAS(m.wizard, "no phone - plug");
	CHECK(!m.menu_enabled[0]);
	CHECK(m.menu_enabled[1] && m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, false, 0) == AT_UI_ACTION_NONE);

	s.state = AT_STATUS_TETHERING_OFF;
	s.reason = AT_STATUS_REASON_NO_RNDIS;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.state_word, "TETHERING OFF");
	CHECK_HAS(m.wizard, "phone plugged - turn on usb tethering");
	CHECK(m.menu_enabled[0]); /* reconnect re-runs the session */

	s.state = AT_STATUS_CONNECTING;
	s.reason = AT_STATUS_REASON_DHCP;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.state_word, "CONNECTING");
	CHECK_HAS(m.wizard, "getting ip address");
	CHECK(!m.menu_enabled[0]);

	s.state = AT_STATUS_ERROR;
	s.reason = AT_STATUS_REASON_DHCP_FAILED;
	s.last_error = AT_STATUS_REASON_DHCP_FAILED;
	at_ui_build_main(&s, false, 0, &m);
	CHECK_STR(m.state_word, "ERROR");
	CHECK(m.state_is_error);
	CHECK_HAS(m.wizard, "dhcp failed");
	CHECK(m.menu_enabled[0]);

	/* No status at all, and stale status: honest, menu safe. */
	at_ui_build_main(NULL, true, 0, &m);
	CHECK_STR(m.state_word, "NO STATUS");
	CHECK_HAS(m.wizard, "anytether_ui.txt");
	CHECK_HAS(m.wizard, "home folder");
	CHECK(!m.menu_enabled[0] && m.menu_enabled[1] &&
	      !m.menu_enabled[2]);
	CHECK_STR(m.download_value, "--");
	s = snap_online();
	at_ui_build_main(&s, true, 0, &m);
	CHECK_STR(m.state_word, "STALE");
	CHECK_HAS(m.wizard, "stopped updating");
	CHECK(!m.menu_enabled[0] && m.menu_enabled[1] &&
	      !m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, true, 2) == AT_UI_ACTION_NONE);
	CHECK(at_ui_menu_action(&s, true, 1) ==
	      AT_UI_ACTION_DETAILS);

	/* Turn off/on row only exists in stage C. */
	s = snap_online(); s.stage = 0;
	at_ui_build_main(&s, false, 2, &m);
	CHECK(!m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, false, 2) == AT_UI_ACTION_NONE);
	s.stage = 3;
	/* Forwarding blocked: guard disables turn-on (reboot),
	 * auto-reverted keeps turn-on/reconnect as the retry,
	 * state word is ERROR not ONLINE. */
	s = snap_online();
	s.state = AT_STATUS_ERROR;
	s.reason = AT_STATUS_REASON_FORWARDING_DISABLED;
	s.forwarding_enabled = false;
	s.forwarding_active = false;
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_GUARD;
	at_ui_build_main(&s, false, 2, &m);
	CHECK_STR(m.state_word, "ERROR");
	CHECK_HAS(m.wizard, "disabled this boot");
	CHECK(!m.menu_enabled[2]);
	CHECK(at_ui_menu_action(&s, false, 2) == AT_UI_ACTION_NONE);
	CHECK(m.menu_enabled[0]); /* phone reconnect still ok */
	s.reason = AT_STATUS_REASON_FORWARDING_REVERTED;
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_REVERTED;
	at_ui_build_main(&s, false, 2, &m);
	CHECK_STR(m.state_word, "ERROR");
	CHECK_HAS(m.wizard, "forwarding stopped");
	CHECK_STR(m.menu_label[2], "turn anytether on");
	CHECK(m.menu_enabled[2] && m.menu_enabled[0]);
	CHECK(at_ui_menu_action(&s, false, 2) ==
	      AT_UI_ACTION_FORWARDING_ON);
	CHECK(at_ui_menu_action(&s, false, 0) ==
	      AT_UI_ACTION_RECONNECT);
	/* Safe mode: reconnect row disabled too. */
	s.reason = AT_STATUS_REASON_SAFE_MODE;
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_GUARD;
	at_ui_build_main(&s, false, 0, &m);
	CHECK(!m.menu_enabled[0] && !m.menu_enabled[2]);

	/* Selection clamp + wrap navigation. */
	at_ui_build_main(&s, false, 99, &m);
	CHECK(m.selected == AT_UI_MENU_COUNT - 1);
	CHECK(at_ui_menu_move(0, 1) == 1);
	CHECK(at_ui_menu_move(2, 1) == 0);
	CHECK(at_ui_menu_move(0, -1) == 2);
	CHECK(at_ui_menu_move(1, 0) == 1);
	CHECK(at_ui_menu_action(&s, false, 99) == AT_UI_ACTION_NONE);

	/* Freshness: first sighting is stale until seq advances
	 * (leftover file from a dead plugin never looks live),
	 * freeze >3 s, boot change, older/previous-boot copies
	 * never count as advances. */
	{
		AtUiFreshness f;
		at_ui_freshness_init(&f);
		CHECK(at_ui_freshness_stale(&f, 0));
		s = snap_online();
		CHECK(at_ui_freshness_update(&f, &s, 1000));
		CHECK(at_ui_freshness_update(&f, &s, 2000));
		s.seq++;
		CHECK(!at_ui_freshness_update(&f, &s, 2500));
		CHECK(!at_ui_freshness_update(&f, &s, 5499));
		/* v8.2 hysteresis: >3 s is SUSPECT (last-good,
		 * not display-stale), never an ONLINE/STALE flap. */
		CHECK(!at_ui_freshness_update(&f, &s, 5501));
		CHECK(at_ui_freshness_view(&f, 5501) ==
		      AT_UI_VIEW_SUSPECT);
		s.seq--;
		CHECK(!at_ui_freshness_update(&f, &s, 6000));
		s.seq += 2;
		CHECK(!at_ui_freshness_update(&f, &s, 6500));
		s.boot_id++;
		s.seq = 1;
		CHECK(at_ui_freshness_update(&f, &s, 20000));
		s.seq = 2;
		CHECK(!at_ui_freshness_update(&f, &s, 21000));
		/* Previous boot reappearing: ignored. */
		s.boot_id--;
		s.seq = 999;
		CHECK(!at_ui_freshness_update(&f, &s, 22000));
		/* Age alone past 8 s with <3 no-advance polls since
		 * the advance at 21000 is still SUSPECT; the latch
		 * needs poll count too (see hysteresis block). */
		CHECK(!at_ui_freshness_update(&f, NULL, 25000));
		/* P1 status-copy pick: stale early path must not
	 * shadow live later path. */
	{
		AtUiFreshness pf;
		AtUiStatusCandidate cands[3];
		at_ui_freshness_init(&pf);
		/* Same boot, later path fresher seq wins. */
		cands[0].boot_id = 7; cands[0].seq = 10;
		cands[0].advancing = false;
		cands[1].boot_id = 7; cands[1].seq = 42;
		cands[1].advancing = true;
		cands[2].boot_id = 7; cands[2].seq = 42;
		cands[2].advancing = true;
		CHECK(at_ui_pick_status(cands, 3, &pf) == 1);
		/* Frozen leftover boot vs advancing new boot. */
		cands[0].boot_id = 7; cands[0].seq = 999;
		cands[0].advancing = false;
		cands[1].boot_id = 8; cands[1].seq = 3;
		cands[1].advancing = true;
		CHECK(at_ui_pick_status(cands, 2, &pf) == 1);
		/* Current boot frozen + other boot frozen: stay. */
		pf.have = true; pf.boot_id = 7; pf.seq = 999;
		cands[1].advancing = false;
		CHECK(at_ui_pick_status(cands, 2, &pf) == 0);
		/* Current boot frozen, new boot advancing: move
		 * (plugin restart). */
		cands[1].advancing = true;
		CHECK(at_ui_pick_status(cands, 2, &pf) == 1);
		/* Previous-boot copy never picks, even advancing
		 * with a huge seq. */
		pf.prev_boot_id[0] = 8; pf.prev_boot_count = 1;
		cands[1].seq = 5000;
		CHECK(at_ui_pick_status(cands, 2, &pf) == 0);
		CHECK(at_ui_pick_status(cands, 0, &pf) == -1);
		CHECK(at_ui_pick_status(NULL, 2, &pf) == -1);
	}
	/* Boot ring: A->B->C, then A reappearing is still
		 * a stale copy, and accepts() says so before a
		 * consumer commits it over the live snapshot. */
		{
			AtUiFreshness g;
			AtStatusSnapshot t = snap_online();
			at_ui_freshness_init(&g);
			t.boot_id = 100; t.seq = 1;
			CHECK(at_ui_freshness_accepts(&g, &t));
			at_ui_freshness_update(&g, &t, 0);
			t.seq = 2;
			CHECK(!at_ui_freshness_update(&g, &t, 100));
			t.boot_id = 200; t.seq = 1;
			CHECK(at_ui_freshness_accepts(&g, &t));
			at_ui_freshness_update(&g, &t, 200);
			t.seq = 2;
			at_ui_freshness_update(&g, &t, 300);
			t.boot_id = 300; t.seq = 1;
			at_ui_freshness_update(&g, &t, 400);
			t.seq = 2;
			CHECK(!at_ui_freshness_update(&g, &t, 500));
			t.boot_id = 100; t.seq = 999;
			CHECK(!at_ui_freshness_accepts(&g, &t));
			CHECK(!at_ui_freshness_update(&g, &t, 600));
			t.boot_id = 300;
			CHECK(at_ui_freshness_accepts(&g, &t));
			CHECK(!at_ui_freshness_accepts(&g, NULL));
		}
	}

	/* Command seq + ack notice. */
	CHECK(at_ui_next_cmd_seq(0, 0) == 1);
	CHECK(at_ui_next_cmd_seq(7, 3) == 8);
	CHECK(at_ui_next_cmd_seq(3, 7) == 8);
	s = snap_online();
	s.last_cmd_seq = 8;
	s.last_cmd = AT_STATUS_CMD_RECONNECT;
	s.last_cmd_result = AT_STATUS_CMD_RESULT_OK;
	CHECK(at_ui_format_cmd_notice(&s, 8, buf, sizeof buf) > 0);
	CHECK_STR(buf, "reconnect accepted");
	CHECK(at_ui_format_cmd_notice(&s, 7, buf, sizeof buf) == 0);
	CHECK(at_ui_format_cmd_notice(&s, 0, buf, sizeof buf) == 0);
	/* Serial seq: after wrap, never reissue a seq the
	 * plugin dedupe reads as older than the last sent. */
	CHECK(at_ui_next_cmd_seq(0xFFFFFFFEu, 0) == 1);
	CHECK(at_ui_next_cmd_seq(0xFFFFFFFFu, 0xFFFFFFFEu) == 0);
	CHECK(at_ui_next_cmd_seq(0, 0xFFFFFFFFu) == 1); /* 0 may be acked */
	s.last_cmd_seq = 0;
	CHECK(at_ui_format_cmd_notice(&s, 0, buf, sizeof buf) > 0);
	s.last_cmd_seq = 8;
	s.last_cmd = AT_STATUS_CMD_FORWARDING_OFF;
	s.last_cmd_result = AT_STATUS_CMD_RESULT_REJECTED;
	at_ui_format_cmd_notice(&s, 8, buf, sizeof buf);
	CHECK_HAS(buf, "turn off rejected");
	s.last_cmd = AT_STATUS_CMD_FORWARDING_ON;
	at_ui_format_cmd_notice(&s, 8, buf, sizeof buf);
	CHECK_HAS(buf, "turn on rejected");
	CHECK_HAS(buf, "reboot");
	s.last_cmd = AT_STATUS_CMD_RECONNECT;
	at_ui_format_cmd_notice(&s, 8, buf, sizeof buf);
	CHECK_HAS(buf, "reconnect rejected");
	CHECK_HAS(buf, "unplug");
	s.last_cmd_result = AT_STATUS_CMD_RESULT_IGNORED_STALE;
	at_ui_format_cmd_notice(&s, 8, buf, sizeof buf);
	CHECK_HAS(buf, "ignored (stale)");
	CHECK(at_ui_format_cmd_notice(NULL, 8, buf, sizeof buf) == 0);

	/* Details: all fields, bounded lines, no-status path. */
	s = snap_online();
	s.last_error = AT_STATUS_REASON_LINK_STALE;
	s.last_cmd_seq = 8;
	s.last_cmd = AT_STATUS_CMD_RECONNECT;
	s.last_cmd_result = AT_STATUS_CMD_RESULT_OK;
	s.diag.rx_frames = 100;
	s.diag.tx_frames = 90;
	s.diag.nat_forwarded = 80;
	s.diag.verified_inbound = true;
	at_ui_build_details(&s, false, &d);
	CHECK_STR(d.title, "connection details");
	CHECK(d.line_count > 15 &&
	      d.line_count <= AT_UI_DETAILS_MAX_LINES);
	{
		bool saw_ip = false, saw_nat = false, saw_seq = false;
		uint32_t i;
		for (i = 0; i < d.line_count; i++) {
			if (strstr(d.lines[i], "10.109.117.11"))
				saw_ip = true;
			if (strstr(d.lines[i], "verified"))
				saw_nat = true;
			if (strstr(d.lines[i], "seq 42"))
				saw_seq = true;
			CHECK(strlen(d.lines[i]) < sizeof d.lines[i]);
		}
		CHECK(saw_ip && saw_nat && saw_seq);
	}
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_REVERTED;
	at_ui_build_details(&s, false, &d);
	{
		bool saw_blocked = false, saw_not_probed = false;
		uint32_t i;
		for (i = 0; i < d.line_count; i++) {
			if (strstr(d.lines[i], "auto-revert"))
				saw_blocked = true;
			if (strstr(d.lines[i], "not probed"))
				saw_not_probed = true;
		}
		CHECK(saw_blocked && saw_not_probed);
	}
	s.forwarding_blocked = AT_STATUS_FWD_BLOCKED_NONE;
	at_ui_build_details(NULL, true, &d);
	CHECK(d.line_count >= 2);
	CHECK_HAS(d.lines[0], "no status file");
	at_ui_build_details(&s, true, &d);
	CHECK_HAS(d.lines[0], "STALE");

	/* v8.2 hysteresis: 4 s publish period never STALE,
	 * 9 s freeze enters once, torn polls retained to
	 * 7.9 s, first sighting never ONLINE, strict gate. */
	{
		AtUiFreshness f;
		AtStatusSnapshot t = snap_online();
		uint32_t now;
		at_ui_freshness_init(&f);
		t.seq = 1;
		CHECK(at_ui_freshness_update(&f, &t, 0));
		/* First launch: ONLINE snapshot, STALE render. */
		at_ui_build_main_ex(&t, at_ui_freshness_view(&f, 0),
				    at_ui_freshness_age_ms(&f, 0),
				    0, &m);
		CHECK_STR(m.state_word, "STALE");
		CHECK(!at_ui_freshness_command_ok(&f, 0));
		t.seq = 2;
		CHECK(!at_ui_freshness_update(&f, &t, 1000));
		at_ui_build_main_ex(&t, at_ui_freshness_view(&f, 1000),
				    0, 0, &m);
		CHECK_STR(m.state_word, "ONLINE");
		/* Advances every 4 s, polls in between. */
		for (now = 2000; now <= 49000; now += 1000) {
			if ((now - 1000) % 4000 == 0) {
				t.seq++;
				CHECK(!at_ui_freshness_update(
					&f, &t, now));
				CHECK(at_ui_freshness_view(&f, now) ==
				      AT_UI_VIEW_FRESH);
			} else {
				CHECK(at_ui_freshness_poll(&f, now) !=
				      AT_UI_VIEW_STALE);
			}
			CHECK(!at_ui_freshness_stale(&f, now));
		}
		CHECK(f.stale_enters == 0);
		/* Last advance at 49000. Command gate strict:
		 * age 3000 ok, 3001 not; suspect keeps ONLINE
		 * + delayed note, command rows gated. */
		CHECK(at_ui_freshness_command_ok(&f, 52000));
		CHECK(!at_ui_freshness_command_ok(&f, 52001));
		CHECK(at_ui_freshness_poll(&f, 52001) ==
		      AT_UI_VIEW_SUSPECT);
		at_ui_build_main_ex(&t, AT_UI_VIEW_SUSPECT, 3001,
				    0, &m);
		CHECK_STR(m.state_word, "ONLINE");
		CHECK_HAS(m.wizard, "status delayed 3s");
		CHECK_HAS(m.wizard, "commands paused");
		CHECK(!m.menu_enabled[0] && m.menu_enabled[1] &&
		      !m.menu_enabled[2]);
		CHECK(at_ui_menu_action_ex(&t, AT_UI_VIEW_SUSPECT,
					   0) == AT_UI_ACTION_NONE);
		CHECK(at_ui_menu_action_ex(&t, AT_UI_VIEW_SUSPECT,
					   1) == AT_UI_ACTION_DETAILS);
		/* Torn/no-candidate polls retained through
		 * 7.9 s: still suspect, last-good retained. */
		CHECK(at_ui_freshness_poll(&f, 56000) ==
		      AT_UI_VIEW_SUSPECT);
		CHECK(at_ui_freshness_poll(&f, 56900) ==
		      AT_UI_VIEW_SUSPECT);
		CHECK(f.stale_enters == 0);
		/* 9 s freeze: STALE latches once only. */
		CHECK(at_ui_freshness_poll(&f, 58001) ==
		      AT_UI_VIEW_STALE);
		CHECK(f.stale_enters == 1);
		CHECK(at_ui_freshness_poll(&f, 59000) ==
		      AT_UI_VIEW_STALE);
		CHECK(at_ui_freshness_poll(&f, 70000) ==
		      AT_UI_VIEW_STALE);
		CHECK(f.stale_enters == 1);
		/* Advance exits STALE straight to FRESH. */
		t.seq++;
		CHECK(!at_ui_freshness_update(&f, &t, 71000));
		CHECK(at_ui_freshness_view(&f, 71000) ==
		      AT_UI_VIEW_FRESH);
		CHECK(at_ui_freshness_command_ok(&f, 71000));
		/* STALE needs age AND >=3 polls: two polls
		 * past 8 s stay SUSPECT, third latches. */
		CHECK(at_ui_freshness_poll(&f, 80000) ==
		      AT_UI_VIEW_SUSPECT);
		CHECK(at_ui_freshness_poll(&f, 81000) ==
		      AT_UI_VIEW_SUSPECT);
		CHECK(f.stale_enters == 1);
		CHECK(at_ui_freshness_poll(&f, 82000) ==
		      AT_UI_VIEW_STALE);
		CHECK(f.stale_enters == 2);
		CHECK(f.seq_advances >= 13);
	}
	/* Torn classifier + details labels/counters. */
	{
		static const char torn[] =
			"anytether_status=1\nseq=9\nstate=online\n";
		static const char whole[] =
			"anytether_status=1\nseq=9\nend=1\n";
		AtUiReadDiag rd;
		bool saw_lan = false, saw_phone = false;
		bool saw_plugin = false, saw_gw = false;
		bool saw_pub = false, saw_mgr = false;
		uint32_t i;
		CHECK(at_ui_status_text_torn(
			torn, (uint32_t)strlen(torn)));
		CHECK(!at_ui_status_text_torn(
			whole, (uint32_t)strlen(whole)));
		CHECK(!at_ui_status_text_torn("hello\n", 6));
		CHECK(!at_ui_status_text_torn(NULL, 0));
		s = snap_online();
		s.title_phone_ip = 0; /* ethernet-in honesty */
		s.diag.publish_count = 123;
		s.diag.publish_fail = 2;
		s.diag.publish_rename_fail = 3;
		s.diag.publish_fallback = 4;
		s.diag.publish_gap_max_ms = 4321;
		s.diag.publish_write_max_ms = 87;
		memset(&rd, 0, sizeof rd);
		rd.read_ok = 100; rd.open_fail = 8;
		rd.parse_fail = 1; rd.torn = 5;
		rd.no_candidate = 6; rd.seq_advances = 99;
		rd.stale_enters = 1; rd.age_ms = 3500;
		rd.scan_ms = 12;
		at_ui_build_details_ex(&s, AT_UI_VIEW_SUSPECT,
				       &rd, &d);
		CHECK(d.line_count <= AT_UI_DETAILS_MAX_LINES);
		for (i = 0; i < d.line_count; i++) {
			if (strstr(d.lines[i],
				   "xbox (title) LAN ip") &&
			    strstr(d.lines[i], "192.168.1.213"))
				saw_lan = true;
			if (strstr(d.lines[i],
				   "xbox (title) phone ip") &&
			    strstr(d.lines[i], "--"))
				saw_phone = true;
			if (strstr(d.lines[i], "plugin phone ip") &&
			    strstr(d.lines[i], "10.109.117.24"))
				saw_plugin = true;
			if (strstr(d.lines[i], "phone gateway") &&
			    strstr(d.lines[i], "10.109.117.1"))
				saw_gw = true;
			if (strstr(d.lines[i], "plugin publish") &&
			    strstr(d.lines[i], "renfail 3"))
				saw_pub = true;
			if (strstr(d.lines[i], "manager read") &&
			    strstr(d.lines[i], "torn 5"))
				saw_mgr = true;
			CHECK(strlen(d.lines[i]) <
			      sizeof d.lines[i]);
		}
		CHECK(saw_lan && saw_phone && saw_plugin && saw_gw);
		CHECK(saw_pub && saw_mgr);
		CHECK_HAS(d.lines[0], "status delayed");
		/* No-snapshot details still carry read diag. */
		at_ui_build_details_ex(NULL, AT_UI_VIEW_STALE,
				       &rd, &d);
		CHECK(d.line_count >= 4);
	}

	/* Clock: 2026-12-23 10:16 UTC = unix 1798020960 s.
	 * FILETIME = (unix + 11644473600) * 10^7. Tunis UTC+1
	 * (bias -60) -> 11:16; UTC -> 10:16; UTC-5 -> 05:16. */
	{
		uint64_t ft = (1798020960ull + 11644473600ull) *
			      10000000ull;
		at_ui_format_clock(ft, -60, buf, sizeof buf);
		CHECK_STR(buf, "11:16");
		at_ui_format_clock(ft, 0, buf, sizeof buf);
		CHECK_STR(buf, "10:16");
		at_ui_format_clock(ft, 300, buf, sizeof buf);
		CHECK_STR(buf, "05:16");
		at_ui_format_clock(0, -60, buf, sizeof buf);
		CHECK_STR(buf, "--:--");
		/* 00:30 UTC, bias +60 (UTC-1) wraps to 23:30. */
		ft = (1797985800ull + 11644473600ull) * 10000000ull;
		at_ui_format_clock(ft, 60, buf, sizeof buf);
		CHECK_STR(buf, "23:30");
	}

	printf("test_ui_model: %d checks, %d failures\n",
	       checks, failures);
	return failures ? 1 : 0;
}
