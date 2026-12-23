// SPDX-License-Identifier: GPL-3.0-or-later
// Tether360 v8 interface model: pure state -> screen mapping
// for the approved Metro panel (white + Xbox green #76BC21,
// light grey rows, thin lowercase titles, flat tiles).
//
// Portable C99, no allocation, no floating point, no I/O, no
// printf: the Manager title (shell/manager) renders what this
// layer builds, and a future Guide overlay panel can reuse it
// unchanged. All wording lives here so host tests pin it down;
// the shell only draws tiles/text and reads the controller.
#ifndef ANYTETHER_UI_MODEL_H
#define ANYTETHER_UI_MODEL_H

#include <stdbool.h>
#include <stdint.h>
#include "status.h"

/* Approved palette (Omar 2026-12-23). ARGB. */
#define AT_UI_GREEN 0xFF76BC21u      /* Xbox green, phone tile + selection */
#define AT_UI_WHITE 0xFFFFFFFFu      /* panel background */
#define AT_UI_GREY_ROW 0xFFF2F2F2u   /* light grey rows / stat tiles */
#define AT_UI_GREY_LINE 0xFFD9D9D9u  /* hairlines */
#define AT_UI_TEXT 0xFF1A1A1Au       /* near-black text on white/grey */
#define AT_UI_TEXT_DIM 0xFF595959u   /* secondary text */
#define AT_UI_ON_GREEN 0xFFFFFFFFu   /* text on the green tile/row */
#define AT_UI_ERROR 0xFFB00020u      /* error state word only */

#define AT_UI_MENU_COUNT 3u
#define AT_UI_DETAILS_MAX_LINES 24u
/* v8.2 freshness hysteresis. The plugin publishes at 1 Hz
 * but a busy plugin thread (log/USB bursts) can legitimately
 * slip several seconds; rendering STALE at >3 s made the
 * Manager flicker ONLINE/STALE on hardware while the link
 * was fine. So: age >AT_UI_SUSPECT_MS renders the last-good
 * snapshot with a "status delayed" note (SUSPECT), and
 * STALE only latches at age >AT_UI_STALE_MS after at least
 * AT_UI_STALE_MIN_POLLS consecutive no-advance polls. The
 * command gate stays strict: no commands once age exceeds
 * AT_UI_SUSPECT_MS, suspect or stale. A first sighting is
 * never rendered live (awaiting_advance -> STALE) until seq
 * is seen advancing within that boot. */
#define AT_UI_SUSPECT_MS 3000u
#define AT_UI_STALE_MS 8000u
#define AT_UI_STALE_MIN_POLLS 3u

typedef enum {
	AT_UI_PAGE_MAIN = 0,
	AT_UI_PAGE_DETAILS
} AtUiPage;

/* What pressing A on the selected menu row should do. The
 * shell turns RECONNECT/FORWARDING_* into a command file;
 * DETAILS/BACK/EXIT are local navigation. */
typedef enum {
	AT_UI_ACTION_NONE = 0, /* row disabled: show the wizard line */
	AT_UI_ACTION_RECONNECT,
	AT_UI_ACTION_DETAILS,
	AT_UI_ACTION_FORWARDING_ON,
	AT_UI_ACTION_FORWARDING_OFF,
	AT_UI_ACTION_BACK, /* details -> main */
	AT_UI_ACTION_EXIT  /* main -> dashboard/Aurora */
} AtUiAction;

/* Everything the main panel draws, as ready strings. snap may
 * be NULL (no status file yet); stale means a snapshot exists
 * but its seq stopped advancing (plugin dead/not publishing). */
typedef struct {
	char title[24];        /* "tether360" */
	char state_word[20];   /* ONLINE / CONNECTING / NO PHONE / ... */
	bool state_is_error;
	char wizard[128];      /* plain-English next step */
	/* Green phone tile. */
	char phone_name[AT_STATUS_PHONE_NAME_CAP];
	/* Three labelled addresses (v8.2): the title can sit
	 * on the home LAN while plugin+gateway are on the
	 * phone subnet, and one unlabelled "xbox/gateway"
	 * pair read as one subnet. */
	char phone_line2[64];  /* "xbox LAN 192.168.1.213" /
				  "xbox phone 10.109.117.11" */
	char phone_line3[64];  /* "plugin 10.109.117.113" */
	char phone_line4[64];  /* "phone gw 10.109.117.223" */
	/* Download tile. */
	char download_value[24]; /* "12.4 Mb/s" */
	char download_sub[40];   /* "1.5 GB this session" */
	/* Upload + ping tile. */
	char upload_value[24];
	char upload_sub[48];     /* "ping 3 ms" / "ping --" */
	/* Menu rows: reconnect / connection details / turn off|on. */
	char menu_label[AT_UI_MENU_COUNT][40];
	bool menu_enabled[AT_UI_MENU_COUNT];
	uint32_t selected; /* 0..AT_UI_MENU_COUNT-1 */
	char footer[64];   /* "A select    B back    Y details" */
} AtUiMainScreen;

typedef struct {
	char title[32]; /* "connection details" */
	char lines[AT_UI_DETAILS_MAX_LINES][80];
	uint32_t line_count;
	char footer[64]; /* "B back" */
} AtUiDetailsScreen;

/* Render view from freshness (v8.2 hysteresis). */
typedef enum {
	AT_UI_VIEW_FRESH = 0, /* seq advancing, age <= 3 s */
	AT_UI_VIEW_SUSPECT,   /* age > 3 s: last-good + delayed
				 note, commands gated off */
	AT_UI_VIEW_STALE      /* latched: age > 8 s and >=3
				 no-advance polls, or first
				 sighting not yet advancing */
} AtUiFreshnessView;

/* Freshness tracker for the consumer: feed every parsed
 * snapshot (or a no-candidate poll) with the consumer's own
 * tick. A first sighting (or a boot_id change) is STALE
 * until seq advances within that boot, so a leftover status
 * file from a dead plugin never renders as live; seq going
 * backwards or a previous boot_id reappearing never counts
 * as an advance. Once advancing, SUSPECT/STALE follow the
 * hysteresis above; any advance exits straight to FRESH. */
typedef struct {
	bool have;
	uint32_t boot_id;
	uint32_t seq;
	uint32_t last_advance_ms;
	/* Previous boot_ids (ring): a snapshot from any of them
	 * reappearing (stale copy in another search dir) is
	 * never fresh again, even after several reboots. */
	uint32_t prev_boot_id[4];
	uint32_t prev_boot_count;
	/* True until seq is seen advancing within this boot: a
	 * first sighting may be a leftover file from a dead
	 * plugin, so it renders STALE until it moves. */
	bool awaiting_advance;
	uint32_t first_seen_ms; /* first sighting of this boot */
	uint32_t no_advance_polls; /* consecutive polls with
				      no seq advance */
	bool stale_latched;
	uint32_t seq_advances; /* counter: advances observed */
	uint32_t stale_enters; /* counter: STALE latch entries */
} AtUiFreshness;

void at_ui_freshness_init(AtUiFreshness *f);
/* Record a snapshot sighting; returns true when the render
 * view is STALE (hysteresis-latched, not merely suspect). */
bool at_ui_freshness_update(AtUiFreshness *f,
			    const AtStatusSnapshot *snap,
			    uint32_t now_ms);
/* One consumer poll with no usable snapshot (file absent,
 * torn, or only rejected copies): counts as a no-advance
 * poll for the STALE latch. Call exactly once per scan
 * that did not go through at_ui_freshness_update().
 * Returns the render view after the poll. */
AtUiFreshnessView at_ui_freshness_poll(AtUiFreshness *f,
				       uint32_t now_ms);
/* Render view at now_ms (no poll counted). */
AtUiFreshnessView at_ui_freshness_view(const AtUiFreshness *f,
				       uint32_t now_ms);
/* Display-stale check (view == STALE). */
bool at_ui_freshness_stale(const AtUiFreshness *f, uint32_t now_ms);
/* Age of the last seq advance (or of the first sighting
 * while awaiting one); 0 when nothing was ever seen. */
uint32_t at_ui_freshness_age_ms(const AtUiFreshness *f,
				uint32_t now_ms);
/* Strict command gate: commands may only be sent against a
 * snapshot whose seq advanced within AT_UI_SUSPECT_MS.
 * SUSPECT renders last-good but never sends. */
bool at_ui_freshness_command_ok(const AtUiFreshness *f,
				uint32_t now_ms);
/* Would this snapshot be accepted as current (not a stale
 * copy from a previous boot)? Consumers must check before
 * committing it over their last good snapshot: freshness
 * ignoring a copy does not help if the copy already
 * replaced the rendered state. */
bool at_ui_freshness_accepts(const AtUiFreshness *f,
			     const AtStatusSnapshot *snap);

/* Status-copy selection (P1): the same status file can
 * exist in several search dirs and a stale copy in an
 * early path must not shadow the live one in a later
 * path. The consumer scans EVERY path, records whether
 * each copy's seq advanced since the previous scan, and
 * picks with this pure ranking:
 *  - previous-boot copies (freshness ring) never pick;
 *  - same boot: highest seq wins, whatever the path;
 *  - the freshness tracker's current boot beats other
 *    boots unless another boot is advancing and the
 *    current boot is not (plugin restarted: its new
 *    copy moves, the old copy is frozen);
 *  - with no current boot, an advancing copy beats a
 *    frozen one (live plugin vs leftover file);
 *  - ties keep the earliest path (search precedence).
 * Returns the candidate index, or -1 when none pick. */
typedef struct {
	uint32_t boot_id;
	uint32_t seq;
	bool advancing; /* seq moved since previous scan */
} AtUiStatusCandidate;
int32_t at_ui_pick_status(const AtUiStatusCandidate *cands,
			  uint32_t count, const AtUiFreshness *fresh);

void at_ui_build_main(const AtStatusSnapshot *snap, bool stale,
		      uint32_t selected, AtUiMainScreen *out);
void at_ui_build_main_ex(const AtStatusSnapshot *snap,
			 AtUiFreshnessView view, uint32_t age_ms,
			 uint32_t selected, AtUiMainScreen *out);
/* Consumer-side status-read counters for the details page
 * (Manager shell owns and increments these; ui_model only
 * renders them). torn = header seen but end sentinel
 * missing/oversized (a publish caught mid-write), counted
 * separately from other parse failures. */
typedef struct {
	uint32_t read_ok;
	uint32_t open_fail;
	uint32_t parse_fail;
	uint32_t torn;
	uint32_t no_candidate;
	uint32_t seq_advances;
	uint32_t stale_enters;
	uint32_t age_ms;
	uint32_t scan_ms;
} AtUiReadDiag;
void at_ui_build_details(const AtStatusSnapshot *snap, bool stale,
			 AtUiDetailsScreen *out);
void at_ui_build_details_ex(const AtStatusSnapshot *snap,
			    AtUiFreshnessView view,
			    const AtUiReadDiag *read_diag,
			    AtUiDetailsScreen *out);
/* True when status text looks torn (anytether_status=
 * header present but no end=1 sentinel line): a reader
 * caught a non-atomic overwrite mid-publish. */
bool at_ui_status_text_torn(const char *buf, uint32_t len);

/* Menu navigation wraps (Metro lists wrap). dir +1/-1. */
uint32_t at_ui_menu_move(uint32_t selected, int32_t dir);
/* Action for A on the selected row in this state. */
AtUiAction at_ui_menu_action(const AtStatusSnapshot *snap, bool stale,
			     uint32_t selected);
AtUiAction at_ui_menu_action_ex(const AtStatusSnapshot *snap,
				AtUiFreshnessView view,
				uint32_t selected);
/* Command to send for an action, AT_STATUS_CMD_NONE when the
 * action is local navigation. */
AtStatusCommand at_ui_action_command(AtUiAction action);

/* Next command seq: strictly greater than both the last seq
 * the plugin acknowledged and the last seq we sent this boot,
 * so a Manager restart cannot replay an old command. */
uint32_t at_ui_next_cmd_seq(uint32_t last_cmd_seq_in_status,
			    uint32_t last_sent_seq);

/* Notice line after a command ack, e.g. "reconnect accepted",
 * "turn off rejected - replug the phone". "" when no ack yet
 * or the ack is for a seq we did not send (pass our seq). */
uint32_t at_ui_format_cmd_notice(const AtStatusSnapshot *snap,
				 uint32_t our_last_sent_seq,
				 char *buf, uint32_t cap);

/* "HH:MM" from a KeQuerySystemTime value (100 ns since
 * 1601-01-01 UTC) and minutes west of UTC (Win32 bias;
 * negative east, e.g. Tunis = -60). "--:--" when time is 0. */
uint32_t at_ui_format_clock(uint64_t system_time_100ns,
			    int32_t bias_minutes_west,
			    char *buf, uint32_t cap);

#endif
