// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 Manager v8.2: the approved Metro panel as a
// standalone title (research route (c); also the future Guide
// panel's Details target). White + Xbox green #76BC21, light
// grey rows, lowercase titles, flat tiles: green phone tile,
// download tile, upload+ping tile, menu reconnect / connection
// details / turn anytether off|on, footer A select B back
// Y details, gamertag + clock top right.
//
// Rendering follows the AnyWiFi360 Manager precedent exactly:
// xsdk present + xsdk_text_draw bitmap font + XamInputGetState.
// Flat tiles are rows of U+2588 full-block glyphs (in xsdk's
// misc-fixed font) drawn through the same proven text path -
// no new GPU code. All wording/layout decisions live in the
// pure, host-tested plugin/src/ui_model.c; this shell only
// draws, reads anytether_status.txt (~3 Hz; winner-path
// cache, share-delete reads, hysteresis rendering), and writes
// anytether_cmd.txt. It never touches USB or forwarding: the
// resident plugin owns both, so Manager crashing/exiting can
// never break the phone link. Exiting returns to Aurora/the
// dashboard like any title (a running game is exited - that
// is the known route-(c) cost until the Guide row lands).
//
// Install beside the plugin in Hdd1 Apps AnyTether360 as
// AnyTether360Manager.xex, with anytether_ui.txt beside
// AnyTether360.xex so the plugin publishes status.

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "xsdk/kernel.h"
#include "xsdk/gpu.h"
#include "xsdk/log.h"
#include "xsdk/present.h"
#include "xsdk/text.h"
#include "../../plugin/src/status.h"
#include "../../plugin/src/ui_model.h"

#define MANAGER_VERSION "AnyTether360 Manager v8.2"

/* Candidate locations, plugin home first (mirrors the plugin
 * shim's search dirs, then game:\ beside this .xex). */
/* Plugin home dirs in the plugin's own order first (status/cmd
 * live in exactly one of them), then title-side aliases. */
static const char *const status_paths[] = {
	"\\Device\\Harddisk0\\Partition1\\Apps\\AnyTether360\\anytether_status.txt",
	"\\Device\\Harddisk0\\Partition1\\anytether_status.txt",
	"\\Device\\Mass0\\Apps\\AnyTether360\\anytether_status.txt",
	"\\Device\\Mass0\\anytether_status.txt",
	"\\Device\\Mass1\\Apps\\AnyTether360\\anytether_status.txt",
	"\\Device\\Mass1\\anytether_status.txt",
	"Hdd:\\Apps\\AnyTether360\\anytether_status.txt",
	"Hdd1:\\apps\\AnyTether360\\anytether_status.txt",
	"game:\\anytether_status.txt",
};
static const char *const cmd_paths[] = {
	"\\Device\\Harddisk0\\Partition1\\Apps\\AnyTether360\\anytether_cmd.txt",
	"\\Device\\Harddisk0\\Partition1\\anytether_cmd.txt",
	"\\Device\\Mass0\\Apps\\AnyTether360\\anytether_cmd.txt",
	"\\Device\\Mass0\\anytether_cmd.txt",
	"\\Device\\Mass1\\Apps\\AnyTether360\\anytether_cmd.txt",
	"\\Device\\Mass1\\anytether_cmd.txt",
	"Hdd:\\Apps\\AnyTether360\\anytether_cmd.txt",
	"Hdd1:\\apps\\AnyTether360\\anytether_cmd.txt",
	"game:\\anytether_cmd.txt",
};
static const char *const log_paths[] = {
	"\\Device\\Harddisk0\\Partition1\\Apps\\AnyTether360\\AnyTether360.log",
	"\\Device\\Harddisk0\\Partition1\\AnyTether360.log",
	"\\Device\\Mass0\\Apps\\AnyTether360\\AnyTether360.log",
	"\\Device\\Mass0\\AnyTether360.log",
	"\\Device\\Mass1\\Apps\\AnyTether360\\AnyTether360.log",
	"\\Device\\Mass1\\AnyTether360.log",
	"Hdd:\\Apps\\AnyTether360\\AnyTether360.log",
	"Hdd1:\\apps\\AnyTether360\\AnyTether360.log",
	"game:\\AnyTether360.log",
};
#define NPATHS(a) (sizeof(a) / sizeof((a)[0]))

static uint32_t g_ms;
static uint32_t g_width, g_height;
static uint32_t g_heartbeat;
static bool g_screen;

static void sleep_ms(uint32_t ms)
{
	int64_t interval = -(int64_t)ms * 10000;
	g_ms += ms;
	KeDelayExecutionThread(0, 0, &interval);
}

/* Real elapsed ms for freshness/timeouts: g_ms only advances
 * by sleeps, so blocking file I/O made stale detection run
 * late (audit P2). KeQuerySystemTime is 100 ns units. */
static uint32_t now_ms(void)
{
	uint64_t t = 0;
	KeQuerySystemTime(&t);
	if (!t)
		return g_ms;
	return (uint32_t)(t / 10000u);
}

/* Manager's own log beside the .xex (events only, bounded). */
static void mgr_log(const char *fmt, ...)
{
	char line[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	xsdk_log_write("manager: %s", line);
	FILE *f = fopen("game:\\anytether_manager.log", "a");
	if (f) {
		/* Bound growth across launches: events only, but
		 * append-forever still grows without limit. */
		if (fseek(f, 0, SEEK_END) == 0 && ftell(f) > 65536) {
			fclose(f);
			f = fopen("game:\\anytether_manager.log", "w");
			if (f)
				fprintf(f, "manager: log rotated (>64 KB)\n");
		}
		if (f) {
			fprintf(f, "[%u ms] %s\n", (unsigned)g_ms, line);
			fclose(f);
		}
	}
}

static void breadcrumb(const char *stage)
{
	FILE *f = fopen("game:\\anytether_manager_stage.txt", "w");
	if (f) {
		fprintf(f, "%s %s heartbeat=%u\n", MANAGER_VERSION,
			stage, (unsigned)g_heartbeat);
		fclose(f);
	}
}

/* ---- drawing primitives (text path only) ---- */

/* Flat tile: rows of full-block glyphs at scale 1 (10x20
 * cells). x/y/w/h are multiples of 10/20 by layout. */
static void fill_rect(int32_t x, int32_t y, int32_t w, int32_t h,
		      uint32_t argb)
{
	static char row[128 * 3 + 1];
	static int32_t row_chars = -1; /* cached row width */
	int32_t chars = w / 10;
	int32_t rows = h / 20;
	if (chars > 128)
		chars = 128;
	if (chars != row_chars) {
		for (int32_t i = 0; i < chars; i++)
			memcpy(row + i * 3, "\xE2\x96\x88", 3);
		row[chars * 3] = '\0';
		row_chars = chars;
	}
	for (int32_t r = 0; r < rows; r++)
		xsdk_text_draw(x, y + r * 20, 1, argb, row);
}

static void draw_right(int32_t right_x, int32_t y, uint32_t scale,
		       uint32_t argb, const char *text)
{
	uint32_t w = 0, h = 0;
	xsdk_text_measure(text, scale, &w, &h);
	xsdk_text_draw(right_x - (int32_t)w, y, scale, argb, text);
}

/* Word-wrap at max_chars for tile sub-lines. */
static void draw_wrapped(int32_t x, int32_t y, uint32_t scale,
			 uint32_t argb, const char *text,
			 uint32_t max_chars, int32_t line_h)
{
	char line[128]; /* max_chars can be 116: buffer must fit */
	uint32_t len = (uint32_t)strlen(text);
	uint32_t pos = 0;
	while (pos < len) {
		uint32_t take = len - pos;
		if (take > max_chars) {
			take = max_chars;
			while (take > 0 && text[pos + take] != ' ')
				take--;
			if (!take)
				take = max_chars;
		}
		if (take >= sizeof line)
			take = sizeof line - 1;
		memcpy(line, text + pos, take);
		line[take] = '\0';
		xsdk_text_draw(x, y, scale, argb, line);
		y += line_h;
		pos += take;
		while (pos < len && text[pos] == ' ')
			pos++;
	}
}

/* ---- status / command IPC ---- */

static AtStatusSnapshot g_snap;
static bool g_have_snap;
static AtUiFreshness g_fresh;
static uint32_t g_last_sent_seq;
static uint32_t g_cmd_sent_ms;
static bool g_cmd_pending;
static uint32_t g_notice_until_ms;
static char g_notice[128];

/* Per-path sighting track for advancing detection: a copy
 * whose seq moves between scans is the live plugin; a
 * frozen copy is a leftover, wherever it sits. */
typedef struct {
	bool valid;
	uint32_t boot_id;
	uint32_t seq;
} StatusTrack;
static StatusTrack g_status_track[16];

/* v8.2 read diagnostics + winner-path cache. Full 9-path
 * scans at 3 Hz were slow file I/O on the render thread and
 * the post-scan timestamp understated snapshot age; now the
 * winning path is re-read alone, with a full scan on launch,
 * winner failure, or every 5 s (a plugin restart into a
 * different home is still found within 5 s). */
static AtUiReadDiag g_read_diag;
static int32_t g_winner_path = -1;
static uint32_t g_last_full_scan_ms;

/* Read one status file. Device paths go through NtCreateFile
 * with FILE_SHARE_READ|WRITE|DELETE so the plugin's rename
 * over the file we hold open is not refused for sharing
 * (the v8.1 flicker: rename failed, plugin fell back to a
 * truncating overwrite, reads tore). Alias paths (Hdd:\,
 * game:\) are title-side names the raw NT path may not
 * resolve, so they keep fopen; their share mode is whatever
 * the CRT requests (unknown) - the plugin home is a device
 * path, so the winner is share-delete in practice.
 * Returns bytes read (0 = open/read failure), sets
 * *oversized when the file exceeds the status cap. */
static uint32_t read_status_file(const char *path, char *buf,
				 uint32_t cap, bool *oversized)
{
	*oversized = false;
	if (path[0] == '\\') {
		ANSI_STRING as = { (uint16_t)strlen(path),
				   (uint16_t)strlen(path),
				   (char *)path };
		OBJECT_ATTRIBUTES oa = { 0, &as, 0 };
		IO_STATUS_BLOCK io = { 0, 0 };
		HANDLE f = 0;
		NTSTATUS st = NtCreateFile(
			&f, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0,
			FILE_ATTRIBUTE_NORMAL,
			FILE_SHARE_READ | FILE_SHARE_WRITE |
				0x00000004u /* FILE_SHARE_DELETE */,
			FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT);
		if (!NT_SUCCESS(st))
			return 0;
		st = NtReadFile(f, 0, 0, 0, &io, buf, cap - 1, 0);
		uint32_t n = NT_SUCCESS(st) ?
				     (uint32_t)io.information : 0;
		if (n == cap - 1) {
			char extra;
			IO_STATUS_BLOCK io2 = { 0, 0 };
			if (NT_SUCCESS(NtReadFile(f, 0, 0, 0, &io2,
						  &extra, 1, 0)) &&
			    io2.information)
				*oversized = true;
		}
		NtClose(f);
		return n;
	}
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	size_t n = fread(buf, 1, cap - 1, f);
	*oversized = n == cap - 1 && fgetc(f) != EOF;
	fclose(f);
	return (uint32_t)n;
}

/* One scan (full or winner-only). Commits a picked snapshot
 * and counts exactly one freshness poll: update on commit,
 * poll otherwise. Returns true when a snapshot committed. */
static bool scan_status(bool full, uint32_t scan_start_ms)
{
	static char buf[AT_STATUS_TEXT_CAP];
	static AtStatusSnapshot snaps[16]; /* static: title stack */
	static AtUiStatusCandidate cands[16];
	static uint32_t cand_path[16];
	static uint32_t cand_read_ms[16];
	uint32_t ncand = 0;
	uint32_t npaths = NPATHS(status_paths);
	if (npaths > 16)
		npaths = 16;
	uint32_t first = full ? 0 : (uint32_t)g_winner_path;
	uint32_t last = full ? npaths : first + 1;
	for (uint32_t i = first; i < last; i++) {
		bool oversized = false;
		uint32_t n = read_status_file(status_paths[i], buf,
					      sizeof buf, &oversized);
		/* Timestamp at the read, not after the scan:
		 * freshness age must start when these bytes
		 * were taken. */
		uint32_t read_ms = now_ms();
		if (!n) {
			g_read_diag.open_fail++;
			continue;
		}
		if (oversized) {
			g_read_diag.torn++;
			continue;
		}
		buf[n] = '\0';
		AtStatusSnapshot snap;
		if (!at_status_parse(buf, n, &snap)) {
			if (at_ui_status_text_torn(buf, n))
				g_read_diag.torn++;
			else
				g_read_diag.parse_fail++;
			continue;
		}
		g_read_diag.read_ok++;
		bool advancing = g_status_track[i].valid &&
			g_status_track[i].boot_id == snap.boot_id &&
			(int32_t)(snap.seq - g_status_track[i].seq) > 0;
		g_status_track[i].valid = true;
		g_status_track[i].boot_id = snap.boot_id;
		g_status_track[i].seq = snap.seq;
		snaps[ncand] = snap;
		cands[ncand].boot_id = snap.boot_id;
		cands[ncand].seq = snap.seq;
		cands[ncand].advancing = advancing;
		cand_path[ncand] = i;
		cand_read_ms[ncand] = read_ms;
		ncand++;
	}
	int32_t pick = at_ui_pick_status(cands, ncand, &g_fresh);
	bool committed = false;
	if (pick >= 0) {
		AtStatusSnapshot *snap = &snaps[pick];
		/* Never regress to an older copy of the same
		 * boot (live file torn this scan, only stale
		 * copies left), and never commit a previous
		 * boot's copy. */
		bool regress = g_have_snap &&
			snap->boot_id == g_snap.boot_id &&
			(int32_t)(snap->seq - g_snap.seq) < 0;
		if (!regress &&
		    at_ui_freshness_accepts(&g_fresh, snap)) {
			g_snap = *snap;
			g_have_snap = true;
			g_winner_path = (int32_t)cand_path[pick];
			at_ui_freshness_update(&g_fresh, &g_snap,
					       cand_read_ms[pick]);
			committed = true;
		}
	}
	if (!committed) {
		if (!ncand)
			g_read_diag.no_candidate++;
		at_ui_freshness_poll(&g_fresh, now_ms());
	}
	g_read_diag.scan_ms = now_ms() - scan_start_ms;
	return committed;
}

static bool read_status(void)
{
	uint32_t scan_start = now_ms();
	bool full = g_winner_path < 0 ||
		    scan_start - g_last_full_scan_ms >= 5000;
	if (full) {
		g_last_full_scan_ms = scan_start;
		return scan_status(true, scan_start);
	}
	if (scan_status(false, scan_start))
		return true;
	/* Winner failed/torn/rejected: full scan in the same
	 * poll so a moved plugin is found immediately. The
	 * failed winner poll already counted one freshness
	 * poll; the full scan counts its own - one extra
	 * no-advance poll per winner failure is conservative
	 * (STALE needs 3) and only on real failures. */
	g_last_full_scan_ms = now_ms();
	return scan_status(true, scan_start);
}

/* Write the command to every reachable copy (plugin reads the
 * first in its own search order; dedupe by boot_id+seq makes
 * extra copies harmless). Returns copies written. */
static uint32_t send_command(AtStatusCommand cmd)
{
	AtStatusCommandRequest req;
	char buf[AT_STATUS_CMD_TEXT_CAP];
	/* One command in flight: a second write inside the
	 * plugin's 1 Hz poll overwrites the first unseen
	 * (v8 log: forwarding_on seq 1 then seq 3, seq 2 lost).
	 * Also never send against a stale snapshot/boot. */
	if (g_cmd_pending) {
		snprintf(g_notice, sizeof g_notice,
			 "waiting for the plugin to answer the last command...");
		return 0;
	}
	if (!g_have_snap ||
	    !at_ui_freshness_command_ok(&g_fresh, now_ms())) {
		snprintf(g_notice, sizeof g_notice,
			 "status delayed - not sending commands");
		return 0;
	}
	req.seq = at_ui_next_cmd_seq(g_snap.last_cmd_seq,
				     g_last_sent_seq);
	req.boot_id = g_snap.boot_id;
	req.cmd = cmd;
	req.based_on_ms = g_snap.updated_ms;
	uint32_t len = at_status_cmd_serialize(&req, buf, sizeof buf);
	if (!len)
		return 0;
	uint32_t written = 0;
	for (uint32_t i = 0; i < NPATHS(cmd_paths); i++) {
		FILE *f = fopen(cmd_paths[i], "w");
		if (!f)
			continue;
		if (fwrite(buf, 1, len, f) == len)
			written++;
		fclose(f);
	}
	if (written) {
		g_last_sent_seq = req.seq;
		g_cmd_sent_ms = now_ms();
		g_cmd_pending = true;
		g_notice_until_ms = 0;
		snprintf(g_notice, sizeof g_notice,
			 "sent %s, waiting for the plugin...",
			 at_status_cmd_name(cmd));
		mgr_log("command %s seq %u written to %u path(s)",
			at_status_cmd_name(cmd), (unsigned)req.seq,
			(unsigned)written);
	} else {
		snprintf(g_notice, sizeof g_notice,
			 "could not write anytether_cmd.txt anywhere");
		mgr_log("command %s FAILED: no writable path",
			at_status_cmd_name(cmd));
	}
	return written;
}

/* Log tail for the details X view: last lines of the plugin
 * log, truncated to the screen. */
#define LOG_TAIL_LINES 18
static char g_log_tail[LOG_TAIL_LINES][112];
static uint32_t g_log_tail_count;

static void read_log_tail(void)
{
	g_log_tail_count = 0;
	for (uint32_t i = 0; i < NPATHS(log_paths); i++) {
		FILE *f = fopen(log_paths[i], "r");
		if (!f)
			continue;
		/* Read the last 16 KB and keep whole lines. If
		 * seek/ftell is unavailable on this path, stream
		 * through keeping only the last 16 KB instead of
		 * silently showing the oldest lines as the tail.
		 * Streaming is capped at 4 MB scanned. */
		static char buf[16384];
		long start = 0;
		size_t n = 0;
		if (fseek(f, 0, SEEK_END) == 0 && ftell(f) > 0) {
			long size = ftell(f);
			start = size > (long)sizeof buf - 1 ?
					size - ((long)sizeof buf - 1) : 0;
			if (fseek(f, start, SEEK_SET) != 0)
				start = -1;
			else
				n = fread(buf, 1, sizeof buf - 1, f);
		} else {
			start = -1;
		}
		if (start < 0) {
			uint32_t scanned = 0;
			start = 1; /* first line may be partial */
			fseek(f, 0, SEEK_SET);
			for (;;) {
				size_t got = fread(buf + n, 1,
						   sizeof buf - 1 - n,
						   f);
				if (!got)
					break;
				n += got;
				scanned += (uint32_t)got;
				if (n == sizeof buf - 1) {
					memmove(buf, buf + 8192, n - 8192);
					n -= 8192;
				}
				if (scanned > 4u * 1024u * 1024u)
					break;
			}
		}
		fclose(f);
		if (!n)
			continue;
		buf[n] = '\0';
		char *p = buf;
		if (start > 0) { /* drop the partial first line */
			while (*p && *p != '\n')
				p++;
			if (*p)
				p++;
		}
		while (*p) {
			char *eol = strchr(p, '\n');
			uint32_t len = eol ? (uint32_t)(eol - p) :
					     (uint32_t)strlen(p);
			if (len && p[len - 1] == '\r')
				len--;
			if (g_log_tail_count == LOG_TAIL_LINES) {
				memmove(g_log_tail[0], g_log_tail[1],
					(LOG_TAIL_LINES - 1) *
						sizeof g_log_tail[0]);
				g_log_tail_count--;
			}
			if (len >= sizeof g_log_tail[0])
				len = sizeof g_log_tail[0] - 1;
			memcpy(g_log_tail[g_log_tail_count], p, len);
			g_log_tail[g_log_tail_count][len] = '\0';
			g_log_tail_count++;
			if (!eol)
				break;
			p = eol + 1;
		}
		if (g_log_tail_count)
			return;
	}
}

/* ---- gamertag + clock ---- */

static char g_gamertag[64];
static char g_clock[8] = "--:--";
static uint32_t g_clock_last_ms;

static void refresh_identity(void)
{
	uint32_t now = now_ms();
	if (g_clock_last_ms && now - g_clock_last_ms < 1000)
		return;
	g_clock_last_ms = now ? now : 1;
	if (!g_gamertag[0]) {
		char name[64] = { 0 };
		if (XamUserGetName(0, name, sizeof name) ==
			    ERROR_SUCCESS &&
		    name[0])
			/* Cap so tag + clock fits the header
			 * instead of drawing off-screen left. */
			snprintf(g_gamertag, sizeof g_gamertag,
				 "%.24s", name);
	}
	uint64_t t = 0;
	KeQuerySystemTime(&t);
	int32_t bias = 0;
	TIME_ZONE_INFORMATION tz;
	memset(&tz, 0, sizeof tz);
	uint32_t id = GetTimeZoneInformation(&tz);
	if (id != TIME_ZONE_ID_INVALID)
		bias = tz.bias + (id == TIME_ZONE_ID_DAYLIGHT ?
					  tz.daylight_bias :
					  tz.standard_bias);
	at_ui_format_clock(t, bias, g_clock, sizeof g_clock);
}

/* ---- screens ---- */

static void draw_header(const char *title)
{
	xsdk_text_draw(60, 30, 3, AT_UI_TEXT, title);
	char who[80];
	if (g_gamertag[0])
		snprintf(who, sizeof who, "%s   %s", g_gamertag,
			 g_clock);
	else
		snprintf(who, sizeof who, "%s", g_clock);
	draw_right(1220, 50, 2, AT_UI_TEXT_DIM, who);
	fill_rect(60, 100, 1160, 20, AT_UI_GREEN);
}

static void draw_footer(const char *footer)
{
	xsdk_text_draw(60, 660, 2, AT_UI_TEXT_DIM, footer);
	/* Visual heartbeat: alternates every frame so a frozen
	 * screen is obvious, plus a frame counter. */
	fill_rect(1150, 660, 20, 20,
		  (g_heartbeat & 1) ? AT_UI_GREEN : AT_UI_GREY_LINE);
	char hb[24];
	snprintf(hb, sizeof hb, "%u", (unsigned)g_heartbeat);
	draw_right(1140, 660, 1, AT_UI_TEXT_DIM, hb);
}

static void draw_main(uint32_t selected, AtUiFreshnessView view,
		uint32_t age_ms)
{
	AtUiMainScreen m;
	at_ui_build_main_ex(g_have_snap ? &g_snap : NULL, view, age_ms,
			 selected, &m);
	draw_header(m.title);
	xsdk_text_draw(60, 130, 2,
		       m.state_is_error ? AT_UI_ERROR : AT_UI_GREEN,
		       m.state_word);
	draw_wrapped(60, 180, 1, AT_UI_TEXT_DIM, m.wizard, 116, 22);

	/* Green phone tile. */
	fill_rect(60, 220, 560, 180, AT_UI_GREEN);
	xsdk_text_draw(90, 232, 2, AT_UI_ON_GREEN, m.phone_name);
	xsdk_text_draw(90, 278, 2, AT_UI_ON_GREEN, m.phone_line2);
	xsdk_text_draw(90, 318, 2, AT_UI_ON_GREEN, m.phone_line3);
	xsdk_text_draw(90, 358, 2, AT_UI_ON_GREEN, m.phone_line4);
	/* Download tile. */
	fill_rect(640, 220, 280, 180, AT_UI_GREY_ROW);
	xsdk_text_draw(670, 240, 2, AT_UI_TEXT, m.download_value);
	draw_wrapped(670, 300, 1, AT_UI_TEXT_DIM, m.download_sub,
		     22, 24);
	/* Upload + ping tile. */
	fill_rect(940, 220, 280, 180, AT_UI_GREY_ROW);
	xsdk_text_draw(970, 240, 2, AT_UI_TEXT, m.upload_value);
	draw_wrapped(970, 300, 1, AT_UI_TEXT_DIM, m.upload_sub, 22,
		     24);

	/* Menu rows. */
	for (uint32_t i = 0; i < AT_UI_MENU_COUNT; i++) {
		int32_t y = 420 + (int32_t)i * 70;
		bool sel = i == m.selected;
		fill_rect(60, y, 1160, 60,
			  sel ? AT_UI_GREEN : AT_UI_GREY_ROW);
		xsdk_text_draw(90, y + 10, 2,
			       sel ? AT_UI_ON_GREEN :
			       m.menu_enabled[i] ? AT_UI_TEXT :
						   AT_UI_TEXT_DIM,
			       m.menu_label[i]);
	}
	if (g_notice[0])
		draw_wrapped(60, 632, 1, AT_UI_TEXT, g_notice, 116,
			     22);
	draw_footer(m.footer);
}

static void draw_details(AtUiFreshnessView view, bool show_log)
{
	if (show_log) {
		draw_header("plugin log");
		if (!g_log_tail_count)
			xsdk_text_draw(60, 150, 1, AT_UI_TEXT_DIM,
				       "no AnyTether360.log found beside the plugin");
		for (uint32_t i = 0; i < g_log_tail_count; i++)
			xsdk_text_draw(60, 140 + (int32_t)i * 24, 1,
				       AT_UI_TEXT, g_log_tail[i]);
		draw_footer("B  back      X  details");
		return;
	}
	AtUiDetailsScreen d;
	g_read_diag.seq_advances = g_fresh.seq_advances;
	g_read_diag.stale_enters = g_fresh.stale_enters;
	g_read_diag.age_ms =
		at_ui_freshness_age_ms(&g_fresh, now_ms());
	at_ui_build_details_ex(g_have_snap ? &g_snap : NULL, view,
				&g_read_diag, &d);
	draw_header(d.title);
	for (uint32_t i = 0; i < d.line_count; i++)
		xsdk_text_draw(60, 140 + (int32_t)i * 21, 1,
			       AT_UI_TEXT, d.lines[i]);
	draw_footer("B  back      X  plugin log");
}

static uint32_t read_buttons(int16_t *thumb_ly)
{
	INPUT_STATE input = { 0 };
	if (XamInputGetState(0, 0, &input) != ERROR_SUCCESS) {
		*thumb_ly = 0;
		return 0;
	}
	*thumb_ly = input.gamepad.thumb_ly;
	return input.gamepad.buttons;
}

int main(void)
{
	mgr_log("%s starting", MANAGER_VERSION);
	uint32_t width = 0, height = 0;
	g_screen = NT_SUCCESS(xsdk_gpu_open()) &&
		   NT_SUCCESS(xsdk_text_open()) &&
		   NT_SUCCESS(xsdk_present_open(XSDK_DISPLAY_720P, 2,
					       1, &width, &height));
	g_width = width;
	g_height = height;
	mgr_log("screen %s %ux%u", g_screen ? "on" : "FAILED",
		(unsigned)width, (unsigned)height);
	if (!g_screen)
		return 1;
	breadcrumb("started");
	at_ui_freshness_init(&g_fresh);
	read_status();
	mgr_log("initial status %s",
		g_have_snap ? at_status_state_name(g_snap.state) :
			      "none found");

	AtUiPage page = AT_UI_PAGE_MAIN;
	bool show_log = false;
	uint32_t selected = 0;
	uint32_t prev_buttons = 0;
	uint32_t last_status_ms = 0;
	uint32_t last_stick_ms = 0;
	/* Redraw only when something changed, plus a 250 ms
	 * heartbeat frame (the alternating footer block still
	 * proves the title is alive). Input/status/clock/stale/
	 * notice changes force an immediate frame, so response
	 * latency is unchanged; idle glyph work drops ~5x
	 * (2170 block glyphs/frame at 20 fps -> 4 fps). Polling
	 * cadence (input 50 ms, status 300 ms) is untouched. */
	uint32_t last_draw_ms = 0;
	bool force_draw = true;
	AtUiFreshnessView was_view = AT_UI_VIEW_STALE;
	bool exit_title = false;
	uint32_t last_breadcrumb_ms = 0;

	while (!exit_title) {
		/* Status ~3 Hz; suspect >3 s, STALE >8 s + polls. */
		if (now_ms() - last_status_ms >= 300) {
			uint32_t prev_seq = g_have_snap ? g_snap.seq : 0;
			bool prev_have = g_have_snap;
			char prev_notice[sizeof g_notice];
			snprintf(prev_notice, sizeof prev_notice, "%s",
				 g_notice);
			last_status_ms = now_ms();
			if (read_status()) {
				if (!prev_have || g_snap.seq != prev_seq)
					force_draw = true;
			}
			if (page == AT_UI_PAGE_DETAILS && show_log)
				read_log_tail(); /* live tail */
			/* Command ack / timeout notice. Pending
			 * clears on ack or timeout; the notice
			 * itself expires instead of sticking. */
			if (g_cmd_pending && g_have_snap) {
				char notice[128];
				if (at_ui_format_cmd_notice(
					    &g_snap, g_last_sent_seq,
					    notice, sizeof notice)) {
					g_cmd_pending = false;
					g_notice_until_ms =
						now_ms() + 8000;
					if (strcmp(notice, g_notice)) {
						snprintf(g_notice,
							 sizeof g_notice,
							 "%s", notice);
						mgr_log("%s", notice);
					}
				} else if (now_ms() - g_cmd_sent_ms >
					   5000) {
					g_cmd_pending = false;
					g_notice_until_ms =
						now_ms() + 8000;
					snprintf(g_notice,
						 sizeof g_notice,
						 "no answer from the plugin - is anytether_ui.txt in its home folder?");
				}
			} else if (g_notice[0] && g_notice_until_ms &&
				   (int32_t)(now_ms() -
					     g_notice_until_ms) >= 0) {
				g_notice[0] = '\0';
				g_notice_until_ms = 0;
			}
			if (strcmp(prev_notice, g_notice))
				force_draw = true;
		}
		AtUiFreshnessView view = !g_have_snap ?
			AT_UI_VIEW_STALE :
			at_ui_freshness_view(&g_fresh, now_ms());
		uint32_t age_ms =
			at_ui_freshness_age_ms(&g_fresh, now_ms());
		if (view != was_view) {
			AtUiFreshnessView prev_view = was_view;
			was_view = view;
			force_draw = true;
		/* Log/breadcrumb only STALE enter/exit (v8.2):
		 * suspect<->fresh flaps wrote a breadcrumb file
		 * every flip, adding I/O to the stall. */
			if (view == AT_UI_VIEW_STALE ||
				prev_view == AT_UI_VIEW_STALE) {
				mgr_log("status %s (age %u ms)",
					view == AT_UI_VIEW_STALE ?
						"STALE/none" : "fresh",
					(unsigned)age_ms);
				breadcrumb(view == AT_UI_VIEW_STALE ?
						"status stale" : "status fresh");
			}
		}
		if (now_ms() - last_breadcrumb_ms >= 5000) {
			last_breadcrumb_ms = now_ms();
			breadcrumb(view == AT_UI_VIEW_STALE ?
					"status stale" :
				view == AT_UI_VIEW_SUSPECT ?
					"status delayed" : "status fresh");
		}
		{
			char prev_clock[sizeof g_clock];
			snprintf(prev_clock, sizeof prev_clock, "%s",
				 g_clock);
			refresh_identity();
			if (strcmp(prev_clock, g_clock))
				force_draw = true;
		}

		int16_t thumb_ly = 0;
		uint32_t buttons = read_buttons(&thumb_ly);
		uint32_t pressed = buttons & ~prev_buttons;
		prev_buttons = buttons;

		/* Stick menu move with repeat delay. */
		int32_t stick_dir = 0;
		if (thumb_ly > 16000)
			stick_dir = -1;
		else if (thumb_ly < -16000)
			stick_dir = 1;
		bool stick_move = stick_dir &&
				  now_ms() - last_stick_ms >= 250;
		if (stick_move)
			last_stick_ms = now_ms();

		if (page == AT_UI_PAGE_MAIN) {
			if ((pressed & INPUT_GAMEPAD_DPAD_DOWN) ||
			    (stick_move && stick_dir > 0))
				selected = at_ui_menu_move(selected, 1);
			else if ((pressed & INPUT_GAMEPAD_DPAD_UP) ||
				 (stick_move && stick_dir < 0))
				selected = at_ui_menu_move(selected, -1);
			if (pressed &
			    (INPUT_GAMEPAD_B | INPUT_GAMEPAD_BACK)) {
				exit_title = true;
			} else if (pressed & INPUT_GAMEPAD_Y) {
				page = AT_UI_PAGE_DETAILS;
				show_log = false;
			} else if (pressed & INPUT_GAMEPAD_A) {
				AtUiAction action = at_ui_menu_action_ex(
					g_have_snap ? &g_snap : NULL,
					view, selected);
				AtStatusCommand cmd =
					at_ui_action_command(action);
				if (action == AT_UI_ACTION_DETAILS) {
					page = AT_UI_PAGE_DETAILS;
					show_log = false;
				} else if (cmd != AT_STATUS_CMD_NONE) {
					send_command(cmd);
				} else {
					/* Disabled row: wizard line
					 * already says why. Notice +
					 * log once, not per press. */
					const char *msg =
						"not available right now - see the line above";
					if (strcmp(g_notice, msg)) {
						snprintf(g_notice,
							 sizeof g_notice,
							 "%s", msg);
						g_notice_until_ms =
							now_ms() + 4000;
						mgr_log("menu row %u disabled in this state",
							(unsigned)selected);
					}
				}
			}
		} else {
			if (pressed & INPUT_GAMEPAD_X) {
				show_log = !show_log;
				if (show_log)
					read_log_tail();
			} else if (pressed &
				   (INPUT_GAMEPAD_B | INPUT_GAMEPAD_BACK |
				    INPUT_GAMEPAD_Y)) {
				page = AT_UI_PAGE_MAIN;
			}
		}

		if (pressed || stick_move)
			force_draw = true;
		uint32_t address = 0;
		if ((force_draw || g_ms - last_draw_ms >= 250) &&
		    NT_SUCCESS(xsdk_present_begin(&address, 100))) {
			last_draw_ms = g_ms;
			force_draw = false;
			g_heartbeat++;
			xsdk_gpu_set_target(g_width, g_height);
			if (page == AT_UI_PAGE_MAIN)
				draw_main(selected, view, age_ms);
			else
				draw_details(view, show_log);
			xsdk_gpu_resolve(address, g_width, g_height,
					 AT_UI_WHITE);
			xsdk_present_end();
		}
		sleep_ms(50);
	}

	mgr_log("exiting to dashboard (heartbeat %u)",
		(unsigned)g_heartbeat);
	breadcrumb("exited");
	xsdk_present_close();
	xsdk_text_close();
	xsdk_gpu_close();
	return 0;
}
