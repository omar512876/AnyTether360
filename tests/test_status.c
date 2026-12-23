// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone host tests for plugin/src/status.c (Track 2
// status API). Build/run:
//   cc -std=c99 -Wall -Wextra plugin/src/status.c
//      tests/test_status.c -o /tmp/test_status && /tmp/test_status
#include <stdio.h>
#include <string.h>
#include "../plugin/src/status.h"

static int checks;
static int failures;

#define CHECK(cond)                                                     \
	do {                                                            \
		checks++;                                               \
		if (!(cond)) {                                          \
			failures++;                                     \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__,  \
			       #cond);                                  \
		}                                                       \
	} while (0)

#define CHECK_STR(got, want)                                            \
	do {                                                            \
		checks++;                                               \
		if (strcmp((got), (want)) != 0) {                       \
			failures++;                                     \
			printf("FAIL %s:%d: got \"%s\" want \"%s\"\n",   \
			       __FILE__, __LINE__, (got), (want));      \
		}                                                       \
	} while (0)

/* Facts for a verified online phone link; tests mutate copies. */
static AtStatusFacts online_facts(void)
{
	AtStatusFacts f;
	memset(&f, 0, sizeof f);
	f.now_ms = 100000;
	f.uptime_s = 3723;
	f.device_present = true;
	f.config_done = true;
	f.rndis_found = true;
	f.rndis_ready = true;
	f.dhcp_state = 4;
	f.gw_mac_known = true;
	f.ping_seen = true;
	f.ping_last_ms = 99000;
	f.link_ready = true;
	f.phone_fresh = true;
	f.error = AT_STATUS_REASON_NONE;
	f.vid = 0x04E8;
	f.pid = 0x6864;
	f.mac[0] = 0x02; f.mac[1] = 0x11; f.mac[2] = 0x22;
	f.mac[3] = 0x33; f.mac[4] = 0x44; f.mac[5] = 0x55;
	f.plugin_ip = 0x0A141E18u;    /* 10.20.30.24 */
	f.title_ip = 0xC0A80132u;     /* 192.168.1.50 */
	f.title_phone_ip = 0x0A141E0Bu; /* 10.20.30.11 */
	f.gateway = 0x0A141E01u;      /* 10.20.30.1 */
	f.dns = 0x0A141E01u;
	f.dhcp_ack_seen = true;
	f.dhcp_ack_ms = 90000;
	f.dhcp_lease_s = 3600;
	f.ping_gw_ms = 3;
	f.ping_internet_ms = -1;
	f.session_gen = 2;
	f.nat_sessions = 17;
	f.reconnects = 1;
	f.forwarding_enabled = true;
	f.forwarding_active = true;
	f.stage = 3;
	return f;
}

static void expect_state(AtStatusFacts f, AtStatusState want_state,
			 AtStatusReason want_reason)
{
	AtStatusReason reason = AT_STATUS_REASON_NONE;
	AtStatusState state = at_status_derive_state(&f, &reason);
	CHECK(state == want_state);
	CHECK(reason == want_reason);
}

static void test_derive(void)
{
	AtStatusFacts f;

	f = online_facts();
	expect_state(f, AT_STATUS_ONLINE, AT_STATUS_REASON_NONE);

	/* No phone (stale session fields must not matter). */
	f = online_facts(); f.device_present = false;
	expect_state(f, AT_STATUS_NO_PHONE, AT_STATUS_REASON_NONE);

	/* Phone claimed, config read, no RNDIS: tethering off. */
	f = online_facts();
	f.rndis_found = false; f.rndis_ready = false;
	f.dhcp_state = 0; f.link_ready = false; f.phone_fresh = false;
	f.plugin_ip = 0;
	expect_state(f, AT_STATUS_TETHERING_OFF,
		     AT_STATUS_REASON_NO_RNDIS);

	/* Connecting sub-steps in session order. */
	f = online_facts(); f.config_done = false; f.rndis_found = false;
	f.rndis_ready = false; f.dhcp_state = 0; f.link_ready = false;
	expect_state(f, AT_STATUS_CONNECTING,
		     AT_STATUS_REASON_USB_CONFIG);
	f.config_done = true; f.rndis_found = true;
	expect_state(f, AT_STATUS_CONNECTING,
		     AT_STATUS_REASON_RNDIS_INIT);
	f.rndis_ready = true; f.dhcp_state = 1; f.plugin_ip = 0;
	expect_state(f, AT_STATUS_CONNECTING, AT_STATUS_REASON_DHCP);
	f.dhcp_state = 4; f.plugin_ip = 0x0A141E18u;
	f.gw_mac_known = false; f.phone_fresh = false;
	f.ping_seen = false; /* no reply yet this session */
	expect_state(f, AT_STATUS_CONNECTING,
		     AT_STATUS_REASON_ARP_GATEWAY);
	f.gw_mac_known = true;
	expect_state(f, AT_STATUS_CONNECTING,
		     AT_STATUS_REASON_PING_GATEWAY);

	/* Lease held but link stale: error, not connecting. */
	f = online_facts();
	f.link_ready = false; f.phone_fresh = false;
	expect_state(f, AT_STATUS_ERROR, AT_STATUS_REASON_LINK_STALE);
	/* ACK long ago, gateway never answered: also stale. */
	f = online_facts();
	f.link_ready = false; f.phone_fresh = false;
	f.ping_seen = false; f.dhcp_ack_ms = f.now_ms - 31000;
	expect_state(f, AT_STATUS_ERROR, AT_STATUS_REASON_LINK_STALE);

	/* Parked failure reasons pass through as ERROR. */
	{
		static const AtStatusReason errs[] = {
			AT_STATUS_REASON_USB_CONFIG_FAILED,
			AT_STATUS_REASON_ENDPOINT_FAILED,
			AT_STATUS_REASON_RNDIS_INIT_FAILED,
			AT_STATUS_REASON_MAC_QUERY_FAILED,
			AT_STATUS_REASON_FILTER_FAILED,
			AT_STATUS_REASON_DHCP_FAILED
		};
		size_t i;
		for (i = 0; i < sizeof errs / sizeof errs[0]; i++) {
			f = online_facts();
			f.error = errs[i];
			f.link_ready = false;
			expect_state(f, AT_STATUS_ERROR, errs[i]);
		}
	}

	/* Wedged TRBs are errors even if the gate was ready. */
	f = online_facts(); f.tx_dead = true;
	expect_state(f, AT_STATUS_ERROR, AT_STATUS_REASON_TX_WEDGED);
	f = online_facts(); f.ctrl_dead = true;
	expect_state(f, AT_STATUS_ERROR, AT_STATUS_REASON_CTRL_WEDGED);

	/* Safe mode / disabled win over everything. */
	f = online_facts(); f.safe_mode = true;
	expect_state(f, AT_STATUS_ERROR, AT_STATUS_REASON_SAFE_MODE);
	f = online_facts(); f.plugin_disabled = true; f.safe_mode = true;
	expect_state(f, AT_STATUS_ERROR,
		     AT_STATUS_REASON_PLUGIN_DISABLED);

	/* Online needs every gate fact; missing one is not online. */
	f = online_facts(); f.link_ready = false;
	CHECK(at_status_derive_state(&f, NULL) != AT_STATUS_ONLINE);
	f = online_facts(); f.plugin_ip = 0;
	CHECK(at_status_derive_state(&f, NULL) != AT_STATUS_ONLINE);
	/* Renew in flight (ACK held, ping fresh): still online,
	 * no panel flicker. Initial DHCP (no ACK) is not. */
	f = online_facts(); f.dhcp_state = 3; f.phone_fresh = false;
	expect_state(f, AT_STATUS_ONLINE, AT_STATUS_REASON_NONE);
	f.dhcp_ack_seen = false;
	CHECK(at_status_derive_state(&f, NULL) != AT_STATUS_ONLINE);
	f = online_facts(); f.dhcp_state = 1; f.phone_fresh = false;
	f.ping_last_ms = f.now_ms - 31000; /* ping stale too */
	CHECK(at_status_derive_state(&f, NULL) != AT_STATUS_ONLINE);

	/* Forwarding blocked: phone link verified but title
	 * forwarding latched off must never render ONLINE
	 * (v8 log: guard-disabled boot 700/805, auto-revert
	 * 1189). User turn-off (blocked none) stays ONLINE. */
	f = online_facts();
	f.forwarding_blocked = AT_STATUS_FWD_BLOCKED_REVERTED;
	f.forwarding_enabled = false; f.forwarding_active = false;
	expect_state(f, AT_STATUS_ERROR,
		     AT_STATUS_REASON_FORWARDING_REVERTED);
	f.forwarding_blocked = AT_STATUS_FWD_BLOCKED_GUARD;
	expect_state(f, AT_STATUS_ERROR,
		     AT_STATUS_REASON_FORWARDING_DISABLED);
	f.forwarding_blocked =
		AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED;
	expect_state(f, AT_STATUS_ERROR,
		     AT_STATUS_REASON_FORWARDING_FAILED);
	f = online_facts();
	f.forwarding_enabled = false; f.forwarding_active = false;
	expect_state(f, AT_STATUS_ONLINE, AT_STATUS_REASON_NONE);
	/* Blocked does not mask an earlier connecting step. */
	f = online_facts();
	f.forwarding_blocked = AT_STATUS_FWD_BLOCKED_REVERTED;
	f.link_ready = false; f.phone_fresh = false;
	f.dhcp_state = 1; f.plugin_ip = 0; f.ping_seen = false;
	f.dhcp_ack_seen = false;
	expect_state(f, AT_STATUS_CONNECTING, AT_STATUS_REASON_DHCP);
	/* Config-fail park (config_done, no RNDIS, error set)
	 * is ERROR, not benign tethering-off. */
	f = online_facts();
	f.rndis_found = false; f.rndis_ready = false;
	f.error = AT_STATUS_REASON_USB_CONFIG_FAILED;
	expect_state(f, AT_STATUS_ERROR,
		     AT_STATUS_REASON_USB_CONFIG_FAILED);

	/* NULL facts / NULL reason out are safe. */
	{
		AtStatusReason r = AT_STATUS_REASON_NONE;
		CHECK(at_status_derive_state(NULL, &r) ==
		      AT_STATUS_ERROR);
		CHECK(r == AT_STATUS_REASON_PLUGIN_DISABLED);
	}
}

static void test_lease(void)
{
	CHECK(at_status_lease_remaining_s(true, 90000, 3600, 100000) ==
	      3590);
	CHECK(at_status_lease_remaining_s(false, 90000, 3600, 100000) ==
	      0);
	CHECK(at_status_lease_remaining_s(true, 90000, 0, 100000) == 0);
	/* Expired. */
	CHECK(at_status_lease_remaining_s(true, 0, 60, 61000) == 0);
	CHECK(at_status_lease_remaining_s(true, 0, 60, 60000) == 0);
	CHECK(at_status_lease_remaining_s(true, 0, 60, 59000) == 1);
	/* Clock wrap: ack 5 s before wrap, now 5 s after. */
	CHECK(at_status_lease_remaining_s(true, 0xFFFFEC78u, 3600,
					  5000) == 3590);
}

static void test_build_and_rates(void)
{
	AtStatusTracker tr;
	AtStatusSnapshot s;
	AtStatusFacts f = online_facts();
	bool changed;

	at_status_tracker_init(&tr, 1234567);
	f.down_counter32 = 1000000;
	f.up_counter32 = 100000;
	changed = at_status_build(&tr, &f, &s);
	CHECK(changed); /* first build */
	CHECK(s.state == AT_STATUS_ONLINE);
	CHECK(s.seq == 1);
	CHECK(s.boot_id == 1234567);
	CHECK(s.down_bytes == 1000000);
	CHECK(s.up_bytes == 100000);
	CHECK(s.session_bytes == 1100000);
	CHECK(s.down_bps == 0); /* one sample: no rate yet */
	CHECK(s.up_bps == 0);
	CHECK(s.lease_remaining_s == 3590);
	CHECK_STR(s.phone_name, "Samsung phone");
	CHECK(s.vid == 0x04E8 && s.pid == 0x6864);
	CHECK(s.nat_sessions == 17);
	CHECK(s.forwarding_active);

	/* +1.25 MB down, +125 KB up over 1 s = 10 / 1 Mb/s. */
	f.now_ms += 1000;
	f.down_counter32 += 1250000;
	f.up_counter32 += 125000;
	changed = at_status_build(&tr, &f, &s);
	CHECK(!changed);
	CHECK(s.seq == 2);
	CHECK(s.down_bps == 10000000);
	CHECK(s.up_bps == 1000000);
	CHECK(s.down_bytes == 2250000);

	/* Idle second: windowed rate halves (2 s window). */
	f.now_ms += 1000;
	at_status_build(&tr, &f, &s);
	CHECK(s.down_bps == 5000000);
	CHECK(s.up_bps == 500000);

	/* Samples older than the 5 s window drop out: after a
	 * 10 s idle gap the rate is 0, not a stale average. */
	f.now_ms += 10000;
	at_status_build(&tr, &f, &s);
	CHECK(s.down_bps == 0);
	CHECK(s.up_bps == 0);

	/* 32-bit counter wrap counts the wrapped delta. */
	f.now_ms += 1000;
	f.down_counter32 = 0xFFFFFFF0u;
	at_status_build(&tr, &f, &s); /* re-baseline sample */
	{
		uint64_t before = s.down_bytes;
		f.now_ms += 1000;
		f.down_counter32 = 0x00000010u; /* +32 across wrap */
		at_status_build(&tr, &f, &s);
		CHECK(s.down_bytes == before + 32);
	}

	/* Builds at 4 Hz sample at ~1 Hz: 250 ms builds must not
	 * shrink the rate window to the 8-sample ring span. */
	{
		AtStatusTracker tr4;
		AtStatusFacts g = online_facts();
		at_status_tracker_init(&tr4, 11);
		g.down_counter32 = 0; g.up_counter32 = 0;
		at_status_build(&tr4, &g, &s);
		for (int i = 0; i < 20; i++) {
			g.now_ms += 250;
			g.down_counter32 += 312500; /* 10 Mb/s */
			at_status_build(&tr4, &g, &s);
		}
		/* 5 s at 10 Mb/s, windowed over ~5 s: ~10 Mb/s,
		 * not a 1.75 s ring average of the same (equal
		 * here) - the sample count is the real check. */
		CHECK(s.down_bps > 9000000 && s.down_bps < 11000000);
		CHECK(tr4.sample_count <= 6);
	}

	/* Clock wrap: rate across the 32-bit ms wrap. */
	{
		AtStatusTracker tr2;
		AtStatusFacts g = online_facts();
		at_status_tracker_init(&tr2, 7);
		g.now_ms = 0xFFFFFE0Cu; /* 500 ms before wrap */
		g.down_counter32 = 0;
		g.up_counter32 = 0;
		at_status_build(&tr2, &g, &s);
		g.now_ms = 500; /* 1000 ms later, across wrap */
		g.down_counter32 = 125000; /* 1 Mb/s */
		at_status_build(&tr2, &g, &s);
		CHECK(s.down_bps == 1000000);
		CHECK(s.updated_ms == 500);
	}

	/* New session (gen change) re-baselines: counters reset
	 * to small values without a huge wrap delta, rates 0. */
	f.session_gen++;
	f.now_ms += 1000;
	f.down_counter32 = 500;
	f.up_counter32 = 50;
	at_status_build(&tr, &f, &s);
	CHECK(s.down_bytes == 500);
	CHECK(s.up_bytes == 50);
	CHECK(s.session_bytes == 550);
	CHECK(s.down_bps == 0);

	/* Unplug: state change reported, rates zero at once,
	 * session totals kept for the panel. */
	f.device_present = false;
	f.now_ms += 1000;
	changed = at_status_build(&tr, &f, &s);
	CHECK(changed);
	CHECK(s.state == AT_STATUS_NO_PHONE);
	CHECK(s.down_bps == 0 && s.up_bps == 0);
	CHECK(s.session_bytes == 550);
	CHECK_STR(s.phone_name, "No phone");

	/* Explicit phone name wins; long names truncate safely. */
	f = online_facts();
	f.phone_name = "Galaxy A15";
	at_status_build(&tr, &f, &s);
	CHECK_STR(s.phone_name, "Galaxy A15");
	/* No phone: previous session addresses/lease/ping
	 * must not render as current. */
	{
		AtStatusTracker tr5;
		AtStatusFacts f5 = online_facts();
		at_status_tracker_init(&tr5, 9);
		at_status_build(&tr5, &f5, &s);
		CHECK(s.plugin_ip != 0 && s.lease_remaining_s > 0);
		f5.device_present = false;
		at_status_build(&tr5, &f5, &s);
		CHECK(s.state == AT_STATUS_NO_PHONE);
		CHECK(s.plugin_ip == 0 && s.gateway == 0 &&
		      s.dns == 0 && s.title_phone_ip == 0);
		CHECK(s.lease_remaining_s == 0);
		CHECK(s.ping_gw_ms == -1 &&
		      s.ping_internet_ms == -1);
		CHECK(s.vid == 0 && s.pid == 0 && s.mac[0] == 0);
		CHECK(!s.forwarding_active && s.nat_sessions == 0);
		CHECK(s.title_ip != 0); /* console identity kept */
	}
	CHECK_STR(s.phone_name, "No phone");
	f.phone_name = "A very long phone name that exceeds the cap";
	at_status_build(&tr, &f, &s);
	CHECK(strlen(s.phone_name) == AT_STATUS_PHONE_NAME_CAP - 1);

	/* Sticky last error: survives recovery to ONLINE. */
	{
		AtStatusTracker tr3;
		AtStatusFacts g = online_facts();
		at_status_tracker_init(&tr3, 9);
		g.error = AT_STATUS_REASON_DHCP_FAILED;
		g.link_ready = false;
		at_status_build(&tr3, &g, &s);
		CHECK(s.state == AT_STATUS_ERROR);
		CHECK(s.last_error == AT_STATUS_REASON_DHCP_FAILED);
		g = online_facts();
		at_status_build(&tr3, &g, &s);
		CHECK(s.state == AT_STATUS_ONLINE);
		CHECK(s.last_error == AT_STATUS_REASON_DHCP_FAILED);
	}
}

static void test_publish_throttle(void)
{
	AtStatusSnapshot a, b;
	memset(&a, 0, sizeof a);
	memset(&b, 0, sizeof b);
	a.state = AT_STATUS_ONLINE;
	b.state = AT_STATUS_ONLINE;

	CHECK(at_status_publish_due(0, false, 0));
	CHECK(!at_status_publish_due(1000, true, 1500));
	CHECK(at_status_publish_due(1000, true, 2000));
	/* Wrap-safe due check. */
	CHECK(at_status_publish_due(0xFFFFFE0Cu, true, 500));
	CHECK(!at_status_publish_due(0xFFFFFE0Cu, true, 100));

	CHECK(at_status_should_publish(NULL, &b, 0, false, 0));
	CHECK(!at_status_should_publish(&a, &b, 1000, true, 1500));
	CHECK(at_status_should_publish(&a, &b, 1000, true, 2000));
	/* State/reason change publishes immediately. */
	b.state = AT_STATUS_NO_PHONE;
	CHECK(at_status_should_publish(&a, &b, 1000, true, 1100));
	b.state = AT_STATUS_ONLINE;
	b.reason = AT_STATUS_REASON_DHCP;
	CHECK(at_status_should_publish(&a, &b, 1000, true, 1100));
}

static void test_format(void)
{
	char buf[96];

	CHECK(at_status_format_ip(0x0A141E18u, buf, sizeof buf) == 11);
	CHECK_STR(buf, "10.20.30.24");
	at_status_format_ip(0, buf, sizeof buf);
	CHECK_STR(buf, "--");
	at_status_format_ip(0xFFFFFFFFu, buf, sizeof buf);
	CHECK_STR(buf, "255.255.255.255");

	{
		static const uint8_t mac[6] =
			{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
		at_status_format_mac(mac, buf, sizeof buf);
		CHECK_STR(buf, "02:11:22:33:44:55");
	}

	at_status_format_rate_bps(0, buf, sizeof buf);
	CHECK_STR(buf, "0 b/s");
	at_status_format_rate_bps(850, buf, sizeof buf);
	CHECK_STR(buf, "850 b/s");
	at_status_format_rate_bps(12400, buf, sizeof buf);
	CHECK_STR(buf, "12.4 Kb/s");
	at_status_format_rate_bps(12400000, buf, sizeof buf);
	CHECK_STR(buf, "12.4 Mb/s");
	at_status_format_rate_bps(999950, buf, sizeof buf);
	CHECK_STR(buf, "1000.0 Kb/s"); /* rounds up within unit */
	at_status_format_rate_bps(1200000000u, buf, sizeof buf);
	CHECK_STR(buf, "1.2 Gb/s");

	at_status_format_bytes(0, buf, sizeof buf);
	CHECK_STR(buf, "0 B");
	at_status_format_bytes(850, buf, sizeof buf);
	CHECK_STR(buf, "850 B");
	at_status_format_bytes(12400, buf, sizeof buf);
	CHECK_STR(buf, "12.4 KB");
	at_status_format_bytes(123000000, buf, sizeof buf);
	CHECK_STR(buf, "123.0 MB");
	at_status_format_bytes(1500000000ull, buf, sizeof buf);
	CHECK_STR(buf, "1.5 GB");
	at_status_format_bytes(2500000000000ull, buf, sizeof buf);
	CHECK_STR(buf, "2.5 TB");

	at_status_format_duration_s(0, buf, sizeof buf);
	CHECK_STR(buf, "0s");
	at_status_format_duration_s(45, buf, sizeof buf);
	CHECK_STR(buf, "45s");
	at_status_format_duration_s(725, buf, sizeof buf);
	CHECK_STR(buf, "12m 05s");
	at_status_format_duration_s(3723, buf, sizeof buf);
	CHECK_STR(buf, "1h 2m");
	at_status_format_duration_s(90061, buf, sizeof buf);
	CHECK_STR(buf, "1d 1h");

	at_status_format_ping_ms(-1, buf, sizeof buf);
	CHECK_STR(buf, "--");
	at_status_format_ping_ms(3, buf, sizeof buf);
	CHECK_STR(buf, "3 ms");

	/* Truncation is safe and NUL-terminated. */
	{
		char small[6];
		uint32_t n = at_status_format_rate_bps(12400000, small,
						       sizeof small);
		CHECK(n == 5);
		CHECK_STR(small, "12.4 ");
		CHECK(at_status_format_ip(0x0A141E18u, small, 0) == 0);
	}

	CHECK_STR(at_status_state_label(AT_STATUS_ONLINE), "Online");
	CHECK_STR(at_status_state_label(AT_STATUS_NO_PHONE), "No phone");
	CHECK_STR(at_status_state_name(AT_STATUS_TETHERING_OFF),
		  "tethering_off");
	CHECK_STR(at_status_reason_name(AT_STATUS_REASON_DHCP_FAILED),
		  "dhcp_failed");
	CHECK(at_status_reason_label(AT_STATUS_REASON_NO_RNDIS)[0] !=
	      '\0');
	CHECK_STR(at_status_reason_label(AT_STATUS_REASON_NONE), "");
}

static void test_guide_line(void)
{
	AtStatusSnapshot s;
	char buf[96];
	memset(&s, 0, sizeof s);

	s.state = AT_STATUS_NO_PHONE;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "No phone - plug in USB, enable tethering");

	s.state = AT_STATUS_TETHERING_OFF;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Phone connected - tethering off");

	s.state = AT_STATUS_CONNECTING;
	s.reason = AT_STATUS_REASON_DHCP;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Connecting - getting IP address...");

	s.state = AT_STATUS_ONLINE;
	s.reason = AT_STATUS_REASON_NONE;
	s.down_bps = 12400000;
	s.up_bps = 1200000;
	s.forwarding_enabled = true;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Online - 12.4 Mb/s down, 1.2 Mb/s up");
	s.forwarding_enabled = false;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf,
		  "Online - 12.4 Mb/s down, 1.2 Mb/s up (forwarding off)");

	s.state = AT_STATUS_ERROR;
	s.reason = AT_STATUS_REASON_DHCP_FAILED;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Error - DHCP failed, toggle tethering");
	s.reason = AT_STATUS_REASON_TX_WEDGED;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf, "Error - USB stuck, replug phone");
	s.reason = AT_STATUS_REASON_FORWARDING_REVERTED;
	at_status_format_guide_line(&s, buf, sizeof buf);
	CHECK_STR(buf,
		  "Error - forwarding stopped, reconnect to retry");
}

static AtStatusSnapshot sample_snapshot(void)
{
	AtStatusTracker tr;
	AtStatusSnapshot s;
	AtStatusFacts f = online_facts();
	at_status_tracker_init(&tr, 1234567);
	f.down_counter32 = 123456789;
	f.up_counter32 = 1234567;
	f.diag.rx_frames = 999;
	f.diag.tx_frames = 888;
	f.diag.tx_dropped = 7;
	f.diag.nat_forwarded = 777;
	f.diag.nat_delivered = 666;
	f.diag.nat_no_mapping = 5;
	f.diag.verified_inbound = true;
	f.diag.publish_count = 1234;
	f.diag.publish_fail = 5;
	f.diag.publish_rename_fail = 6;
	f.diag.publish_fallback = 7;
	f.diag.publish_gap_max_ms = 4567;
	f.diag.publish_write_max_ms = 89;
	f.last_cmd_seq = 7;
	f.last_cmd = AT_STATUS_CMD_FORWARDING_ON;
	f.last_cmd_result = AT_STATUS_CMD_RESULT_OK;
	at_status_build(&tr, &f, &s);
	s.down_bps = 12400000;
	s.up_bps = 1200000;
	return s;
}

static void test_serialize_roundtrip(void)
{
	AtStatusSnapshot s = sample_snapshot();
	AtStatusSnapshot p;
	char buf[AT_STATUS_TEXT_CAP];
	uint32_t n = at_status_serialize(&s, buf, sizeof buf);

	CHECK(n > 0 && n < sizeof buf);
	CHECK(buf[n] == '\0');
	CHECK(strstr(buf, "anytether_status=1\n") == buf);
	CHECK(strstr(buf, "state=online\n") != NULL);
	CHECK(strstr(buf, "vid=04e8\n") != NULL);
	CHECK(strstr(buf, "plugin_ip=10.20.30.24\n") != NULL);
	CHECK(strstr(buf, "end=1\n") != NULL);

	memset(&p, 0xAA, sizeof p);
	CHECK(at_status_parse(buf, n, &p));
	CHECK(p.seq == s.seq);
	CHECK(p.boot_id == s.boot_id);
	CHECK(p.updated_ms == s.updated_ms);
	CHECK(p.state == s.state);
	CHECK(p.reason == s.reason);
	CHECK(p.last_error == s.last_error);
	CHECK_STR(p.phone_name, s.phone_name);
	CHECK(p.vid == s.vid && p.pid == s.pid);
	CHECK(memcmp(p.mac, s.mac, 6) == 0);
	CHECK(p.plugin_ip == s.plugin_ip);
	CHECK(p.title_ip == s.title_ip);
	CHECK(p.title_phone_ip == s.title_phone_ip);
	CHECK(p.gateway == s.gateway);
	CHECK(p.dns == s.dns);
	CHECK(p.lease_remaining_s == s.lease_remaining_s);
	CHECK(p.ping_gw_ms == 3);
	CHECK(p.ping_internet_ms == -1);
	CHECK(p.down_bytes == s.down_bytes);
	CHECK(p.up_bytes == s.up_bytes);
	CHECK(p.session_bytes == s.session_bytes);
	CHECK(p.down_bps == s.down_bps);
	CHECK(p.up_bps == s.up_bps);
	CHECK(p.nat_sessions == s.nat_sessions);
	CHECK(p.uptime_s == s.uptime_s);
	CHECK(p.reconnects == s.reconnects);
	CHECK(p.forwarding_enabled == s.forwarding_enabled);
	CHECK(p.forwarding_active == s.forwarding_active);
	CHECK(p.stage == s.stage);
	CHECK(p.last_cmd_seq == 7);
	CHECK(p.last_cmd == AT_STATUS_CMD_FORWARDING_ON);
	CHECK(p.last_cmd_result == AT_STATUS_CMD_RESULT_OK);
	CHECK(p.diag.rx_frames == 999);
	CHECK(p.diag.nat_forwarded == 777);
	CHECK(p.diag.verified_inbound);
	CHECK(p.diag.publish_count == 1234);
	CHECK(p.diag.publish_fail == 5);
	CHECK(p.diag.publish_rename_fail == 6);
	CHECK(p.diag.publish_fallback == 7);
	CHECK(p.diag.publish_gap_max_ms == 4567);
	CHECK(p.diag.publish_write_max_ms == 89);
	CHECK(strstr(buf, "diag_publish_count=1234\n") != NULL);
	CHECK(strstr(buf, "diag_publish_rename_fail=6\n") != NULL);
	CHECK(strstr(buf, "fwd_blocked=0\n") != NULL);
	{
		AtStatusSnapshot q = s;
		q.forwarding_blocked = AT_STATUS_FWD_BLOCKED_REVERTED;
		n = at_status_serialize(&q, buf, sizeof buf);
		CHECK(n > 0 && at_status_parse(buf, n, &p));
		CHECK(p.forwarding_blocked ==
		      AT_STATUS_FWD_BLOCKED_REVERTED);
	}

	/* CRLF line endings parse too. */
	{
		char crlf[AT_STATUS_TEXT_CAP + 64];
		uint32_t i, j = 0;
		for (i = 0; i < n; i++) {
			if (buf[i] == '\n')
				crlf[j++] = '\r';
			crlf[j++] = buf[i];
		}
		CHECK(at_status_parse(crlf, j, &p));
		CHECK(p.seq == s.seq);
	}

	/* Unknown keys are ignored (forward compatibility). */
	{
		char extra[AT_STATUS_TEXT_CAP + 64];
		uint32_t m;
		memcpy(extra, buf, n - 6); /* strip "end=1\n" */
		m = n - 6;
		m += (uint32_t)sprintf(extra + m,
				       "future_field=hello\nend=1\n");
		CHECK(at_status_parse(extra, m, &p));
		CHECK(p.state == AT_STATUS_ONLINE);
	}

	/* Old snapshot without diag_publish_* keys parses
	 * with zeroed publish counters. */
	{
		char old[AT_STATUS_TEXT_CAP];
		uint32_t m = 0, i;
		bool skip = false;
		for (i = 0; i < n; i++) {
			if (i == 0 || buf[i - 1] == '\n')
				skip = strncmp(buf + i,
					       "diag_publish_", 13) == 0;
			if (!skip)
				old[m++] = buf[i];
		}
		memset(&p, 0xAA, sizeof p);
		CHECK(at_status_parse(old, m, &p));
		CHECK(p.diag.publish_count == 0);
		CHECK(p.diag.publish_rename_fail == 0);
		CHECK(p.diag.publish_gap_max_ms == 0);
	}

	/* Too-small buffer: serialise refuses, no truncation. */
	{
		char small[32];
		CHECK(at_status_serialize(&s, small, sizeof small) == 0);
	}

	/* Phone name with newline/'=' is sanitised to one line. */
	{
		AtStatusSnapshot q = s;
		strcpy(q.phone_name, "Bad\nName=1");
		n = at_status_serialize(&q, buf, sizeof buf);
		CHECK(n > 0);
		CHECK(at_status_parse(buf, n, &p));
		CHECK_STR(p.phone_name, "Bad Name 1");
	}
}

static void expect_bad(const char *text)
{
	AtStatusSnapshot p;
	memset(&p, 0xAA, sizeof p);
	CHECK(!at_status_parse(text, (uint32_t)strlen(text), &p));
	/* *out untouched on failure. */
	CHECK(((unsigned char *)&p)[0] == 0xAA);
}

static void test_parse_malformed(void)
{
	expect_bad("");
	expect_bad("hello\n");
	expect_bad("anytether_status=2\nseq=1\nboot_id=1\n"
		   "state=online\nend=1\n"); /* future version */
	expect_bad("seq=1\nboot_id=1\nstate=online\nend=1\n");
	expect_bad("anytether_status=1\nboot_id=1\nstate=online\n"
		   "end=1\n"); /* no seq */
	expect_bad("anytether_status=1\nseq=1\nstate=online\n"
		   "end=1\n"); /* no boot_id */
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\n"); /* torn write: no end */
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=bogus\nend=1\n");
	expect_bad("anytether_status=1\nseq=abc\nboot_id=1\n"
		   "state=online\nend=1\n");
	expect_bad("anytether_status=1\nseq=-1\nboot_id=1\n"
		   "state=online\nend=1\n");
	expect_bad("anytether_status=1\nseq=4294967296\nboot_id=1\n"
		   "state=online\nend=1\n"); /* u32 overflow */
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\ndown_bytes=99999999999999999999\n"
		   "end=1\n"); /* u64 overflow */
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nplugin_ip=10.0.0.256\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nplugin_ip=10.0.0\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nmac=02:11:22:33:44\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nvid=zz\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nforwarding_active=2\nend=1\n");
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nping_gw_ms=1.5\nend=1\n");
	expect_bad("anytether_status=1\nseq 1\nboot_id=1\n"
		   "state=online\nend=1\n"); /* no '=' */
	expect_bad("anytether_status=1\nseq=1\nboot_id=1\n"
		   "state=online\nend=0\n");

	/* Torn overwrite tail after end=1 must not overwrite
	 * the new snapshot with old duplicate keys. */
	expect_bad("anytether_status=1\nseq=9\nboot_id=1\n"
		   "state=online\nend=1\nseq=1\nstate=no_phone\n"
		   "end=1\n");
	expect_bad("anytether_status=1\nseq=9\nboot_id=1\n"
		   "state=error\nfwd_blocked=9\nend=1\n");

	/* Minimal valid file: defaults fill the rest. */
	{
		AtStatusSnapshot p;
		const char *min =
			"anytether_status=1\nseq=5\nboot_id=6\n"
			"state=no_phone\nend=1\n";
		CHECK(at_status_parse(min, (uint32_t)strlen(min), &p));
		CHECK(p.seq == 5 && p.boot_id == 6);
		CHECK(p.state == AT_STATUS_NO_PHONE);
		CHECK(p.ping_gw_ms == -1);
		CHECK(p.plugin_ip == 0);
		CHECK(p.phone_name[0] == '\0');
	}
}

static void test_commands(void)
{
	AtStatusCommandRequest req, p;
	char buf[AT_STATUS_CMD_TEXT_CAP];
	uint32_t n;

	req.seq = 8;
	req.boot_id = 1234567;
	req.cmd = AT_STATUS_CMD_RECONNECT;
	n = at_status_cmd_serialize(&req, buf, sizeof buf);
	CHECK(n > 0);
	CHECK(strstr(buf, "cmd=reconnect\n") != NULL);
	CHECK(at_status_cmd_parse(buf, n, &p));
	CHECK(p.seq == 8 && p.boot_id == 1234567);
	CHECK(p.cmd == AT_STATUS_CMD_RECONNECT);

	req.cmd = AT_STATUS_CMD_FORWARDING_OFF;
	n = at_status_cmd_serialize(&req, buf, sizeof buf);
	CHECK(at_status_cmd_parse(buf, n, &p));
	CHECK(p.cmd == AT_STATUS_CMD_FORWARDING_OFF);

	req.cmd = AT_STATUS_CMD_REBOOT;
	n = at_status_cmd_serialize(&req, buf, sizeof buf);
	CHECK(n > 0);
	CHECK(strstr(buf, "cmd=reboot\n") != NULL);
	CHECK(at_status_cmd_parse(buf, n, &p));
	CHECK(p.cmd == AT_STATUS_CMD_REBOOT);
	CHECK(strcmp(at_status_cmd_name(AT_STATUS_CMD_REBOOT),
		     "reboot") == 0);

	/* NONE is not a writable command. */
	req.cmd = AT_STATUS_CMD_NONE;
	CHECK(at_status_cmd_serialize(&req, buf, sizeof buf) == 0);

	/* Dedupe: right boot + newer seq only. */
	req.seq = 8;
	req.boot_id = 1234567;
	req.cmd = AT_STATUS_CMD_RECONNECT;
	CHECK(at_status_cmd_is_new(&req, 1234567, 7));
	CHECK(!at_status_cmd_is_new(&req, 1234567, 8)); /* replay */
	CHECK(!at_status_cmd_is_new(&req, 1234567, 9)); /* older */
	CHECK(!at_status_cmd_is_new(&req, 999, 0));     /* stale boot */
	/* Seq wrap: 1 is newer than 0xFFFFFFFF. */
	req.seq = 1;
	CHECK(at_status_cmd_is_new(&req, 1234567, 0xFFFFFFFFu));

	/* based_on_ms round-trips; expiry is wrap-safe and
	 * absent based_on (old sender) never expires. */
	req.seq = 9;
	req.based_on_ms = 100000;
	n = at_status_cmd_serialize(&req, buf, sizeof buf);
	CHECK(at_status_cmd_parse(buf, n, &p));
	CHECK(p.based_on_ms == 100000);
	CHECK(at_status_cmd_is_fresh(&p, 100000));
	CHECK(at_status_cmd_is_fresh(&p, 115000));
	CHECK(!at_status_cmd_is_fresh(&p, 115001));
	CHECK(!at_status_cmd_is_fresh(&p, 99999)); /* future */
	p.based_on_ms = 0;
	CHECK(at_status_cmd_is_fresh(&p, 999999999u));
	p.based_on_ms = 0xFFFFF000u;
	CHECK(at_status_cmd_is_fresh(&p, 5000)); /* wrap age */
	CHECK(!at_status_cmd_is_fresh(NULL, 0));

	/* Malformed command files. */
	{
		static const char *bad[] = {
			"",
			"anytether_cmd=2\nseq=1\nboot_id=1\n"
			"cmd=reconnect\nend=1\n",
			"anytether_cmd=1\nseq=1\nboot_id=1\nend=1\n",
			"anytether_cmd=1\nseq=1\nboot_id=1\n"
			"cmd=explode\nend=1\n",
			"anytether_cmd=1\nseq=1\nboot_id=1\n"
			"cmd=none\nend=1\n",
			"anytether_cmd=1\nseq=1\nboot_id=1\n"
			"cmd=reconnect\n", /* torn */
		};
		size_t i;
		for (i = 0; i < sizeof bad / sizeof bad[0]; i++)
			CHECK(!at_status_cmd_parse(
				bad[i], (uint32_t)strlen(bad[i]), &p));
	}
}

static void test_serialize_max(void)
{
	/* Worst-case field widths (incl. maxed diag_publish_*
	 * counters via 0xFF fill) must fit the 1536 cap: a
	 * truncated snapshot is never published, so overflow
	 * would silently freeze the panel. */
	AtStatusSnapshot s;
	char buf[AT_STATUS_TEXT_CAP];
	memset(&s, 0xFF, sizeof s);
	s.state = AT_STATUS_TETHERING_OFF;
	s.reason = AT_STATUS_REASON_USB_CONFIG_FAILED;
	s.last_error = AT_STATUS_REASON_PLUGIN_DISABLED;
	memset(s.phone_name, 'x', sizeof s.phone_name - 1);
	s.phone_name[sizeof s.phone_name - 1] = '\0';
	s.ping_gw_ms = -2147483647 - 1;
	s.ping_internet_ms = 2147483647;
	s.last_cmd = AT_STATUS_CMD_FORWARDING_OFF;
	s.last_cmd_result = AT_STATUS_CMD_RESULT_IGNORED_STALE;
	s.forwarding_enabled = true;
	s.forwarding_active = true;
	s.diag.verified_inbound = true;
	uint32_t n = at_status_serialize(&s, buf, sizeof buf);
	CHECK(n > 0 && n < AT_STATUS_TEXT_CAP);
	AtStatusSnapshot p;
	CHECK(at_status_parse(buf, n, &p));
	CHECK(p.seq == 0xFFFFFFFFu);
	CHECK(p.down_bytes == 0xFFFFFFFFFFFFFFFFull);
}

int main(void)
{
	test_derive();
	test_lease();
	test_build_and_rates();
	test_publish_throttle();
	test_format();
	test_guide_line();
	test_serialize_roundtrip();
	test_parse_malformed();
	test_commands();
	test_serialize_max();
	printf("test_status: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
