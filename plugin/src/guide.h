// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 Guide row spike (Track 1): pure logic for the
// Guide -> Media -> AnyTether360 row + white/green Metro panel.
//
// Portable C99, no allocation, no floating point, no I/O: the
// shell (shell/plugin) owns flag/guard files, hud memory, hooks
// and controller polling; everything decidable on host lives
// here and is pinned by tests/test_guide.c.
//
// Mechanism (research: v8-guide-research.md, clean-room facts
// only): there is no Guide extension API. The achievable shape
// is a repurposed stock Media row: intercept hud.xex's imports
// of xam.xex ordinals 714 (XamShowMessageBoxUI, identified),
// 745 (unidentified) and the chained xam@421 fallback that
// catches the Windows Media Center launch, suppress the stock
// action, and show our own overlay panel. PeerSlop already
// patches the Guide on the target console, so every stage is
// flag-gated (anytether_guide.txt, default OFF), boot-guarded
// with a persisted freeze blacklist, and refuses to patch
// anything it cannot attribute.
//
// Staged modes, parsed from the flag file content:
//   0 / off    nothing (absent file = off = v8.0-ui behaviour)
//   1 / probe  read-only: resolve ordinals, scan hud import
//              thunks/slots, log discriminators, patch nothing
//   2 / row    probe + intercept hooks, log hits, always
//              chain-call the original (answers: which ordinal
//              the Media row click reaches, with what args)
//   3 / panel  row + suppress the xam@421 (WMC) launch and
//              open the Metro panel model ONLY when a pinned
//              Guide-open + caller/args signature matches
//              (P0-3). Until row-mode logs pin that signature
//              the signature is unpinned and panel mode must
//              NOT suppress: it logs + chains exactly like
//              row, so the staged test stays possible and no
//              unknown-context hit can break. 714/745 always
//              pass through.
#ifndef ANYTETHER_GUIDE_H
#define ANYTETHER_GUIDE_H

#include <stdbool.h>
#include <stdint.h>
#include "status.h"
#include "ui_model.h"

#define AT_GUIDE_FLAG_NAME "anytether_guide.txt"
#define AT_GUIDE_GUARD_NAME "anytether_guide_guard.txt"
/* Patch timing: never during a title transition (NicDetach
 * lesson). Same settle+title-stable shape as Stage C, but no
 * cap override: if the title never stabilises, never patch. */
#define AT_GUIDE_SETTLE_MS 30000u
#define AT_GUIDE_TITLE_STABLE_MS 10000u
#define AT_GUIDE_PROBE_MS 60000u
/* Probe retry: hud/xam may not be loaded/stable at the
 * first due tick; a no-image probe is not definitive.
 * Retry read-only probe (and, row/panel, the title-stable
 * install gate) every 30 s, at most 10 attempts, then give
 * up for the boot with a log line. A completed scan with
 * zero/refused sites IS definitive: no retry patching. */
#define AT_GUIDE_PROBE_RETRY_MS 30000u
#define AT_GUIDE_PROBE_MAX_ATTEMPTS 10u
/* Risky marker clears only after the hook was EXERCISED
 * (row: first intercept hit; panel: panel open+close, or a
 * chained hit while suppression is unpinned/inert) AND this
 * long patched-and-alive AND AT_GUIDE_EXERCISED_STABLE_MS
 * since the exercise. Time alone never clears (P0-1). */
#define AT_GUIDE_STABLE_CLEAR_MS 60000u
#define AT_GUIDE_EXERCISED_STABLE_MS 10000u
/* Panel inactivity timeout: an open panel with no button
 * activity closes itself (P0-4). */
#define AT_GUIDE_PANEL_TIMEOUT_MS 60000u
/* Strikes at/above this disable the Guide spike entirely
 * until the guard file is edited/deleted by hand. */
#define AT_GUIDE_MAX_STRIKES 2u
/* Ordinals under study. 714 = XamShowMessageBoxUI and
 * 420 = XamLoaderLaunchTitle are identified in xsdk imports;
 * 745 and 421 are NOT identified: 421's role (WMC launch
 * fallback) is AnyLink360's documented behaviour, its exact
 * signature is a console unknown. Do not guess in code. */
#define AT_GUIDE_ORD_MSG_BOX 714u
#define AT_GUIDE_ORD_UNKNOWN_745 745u
#define AT_GUIDE_ORD_WMC_FALLBACK 421u
#define AT_GUIDE_ORD_LAUNCH_TITLE 420u
#define AT_GUIDE_ORD_NOTIFY 656u
/* Kernel VdSwap on 17559 (xsdk HARDWARE.md). Overlay drawing
 * hooks it only after its prologue is pinned by a probe log;
 * until then the draw backend reports draw_ok=0 honestly. */
#define AT_GUIDE_VDSWAP_ADDR 0x800C8B90u
/* Plugin image base (shell/plugin/CMakeLists.txt). */
#define AT_GUIDE_OWN_BASE 0x91580000u
#define AT_GUIDE_OWN_SIZE 0x00100000u
/* Hook arg forwarding: r3-r10 carry 8, the rest are stack
 * args. XamShowMessageBoxUI (714) takes 9 (overlapped is
 * the 9th), so an 8-arg hook would chain-call it with a
 * garbage overlapped pointer. Hooks capture/forward 12;
 * 745/421 signatures are unknown, so >12 args or a
 * float/64-bit return remain a stated row-mode unknown. */
#define AT_GUIDE_ARG_COUNT 12u

typedef enum {
	AT_GUIDE_OFF = 0,
	AT_GUIDE_PROBE = 1,
	AT_GUIDE_ROW = 2,
	AT_GUIDE_PANEL = 3
} AtGuideMode;

/* Parse flag content: one token, case-insensitive, surrounding
 * whitespace ignored: "0"/"off", "1"/"probe", "2"/"row",
 * "3"/"panel". Anything else (including empty) is OFF with
 * *valid=false so the shell can log the bad content once.
 * valid may be NULL. */
AtGuideMode at_guide_parse_mode(const char *buf, uint32_t len,
				bool *valid);
const char *at_guide_mode_name(AtGuideMode mode);

/* ---- boot guard: strikes + freeze blacklist, persisted ----
 * File format (home dir, beside the log; content-based like
 * the netstack guard because delete does not stick):
 *   anytether_guide_guard=1
 *   strikes=0
 *   blacklist=0        bit (1<<mode) per blacklisted mode
 *   risky=0            mode patched last boot, 0 = clean
 *   exercised=0        bit (1<<mode): hook exercised this
 *                      risky phase (persisted, P0-1)
 *   end=1
 * Parse is fail-closed (P1): ALL keys required exactly once,
 * no unknown keys, nothing after end=1, values in range.
 * A torn/legacy file is rejected and the shell must fail
 * closed (guide OFF), never treat it as a clean guard.
 * Before patching row/panel the shell writes risky=<mode>
 * (exercised bit for that mode cleared) and verifies by
 * re-reading; the marker clears only once the hook was
 * exercised and stable (at_guide_guard_clear_due), or after
 * a verified instant-disable unpatch. A boot that finds
 * risky!=0 counts a strike and blacklists that mode and
 * every mode above it (panel depends on row; a row freeze
 * must not be retried as panel), whether or not it was
 * exercised. The blacklist persists across stable clears:
 * only editing/deleting the guard file lifts it. Copies in
 * several dirs OR-merge (blacklist), so a stale copy can
 * never resurrect a blacklisted mode. */
typedef struct {
	uint32_t strikes;
	uint32_t blacklist_mask; /* bit (1u << mode) */
	uint32_t risky_mode;	 /* AtGuideMode, 0 = clean */
	uint32_t exercised_mask; /* bit (1u << mode) */
} AtGuideGuard;

void at_guide_guard_init(AtGuideGuard *g);
/* Parse; false on any malformation, *out untouched. */
bool at_guide_guard_parse(const char *buf, uint32_t len,
			  AtGuideGuard *out);
/* Serialise; length excluding NUL, 0 when cap too small. */
uint32_t at_guide_guard_serialize(const AtGuideGuard *g,
				  char *buf, uint32_t cap);
/* Merge another dir's copy into *dst: blacklist OR, strikes
 * max, risky max, exercised AND (conservative: exercised
 * only counts when every copy agrees). */
void at_guide_guard_merge(AtGuideGuard *dst, const AtGuideGuard *src);

typedef struct {
	AtGuideMode effective; /* mode allowed this boot */
	bool strike_added;     /* leftover risky marker consumed */
	bool strike_exercised; /* ...and it had been exercised */
	bool downgraded;       /* blacklist/safe-mode lowered it */
	bool safe_mode;	       /* strikes >= AT_GUIDE_MAX_STRIKES */
} AtGuideBootDecision;

/* Consume a leftover risky marker into strikes+blacklist
 * (mutates *g; shell persists it), then decide the effective
 * mode: safe mode forces OFF; a blacklisted request downgrades
 * to the highest allowed mode below it (panel->row->probe),
 * keeping diagnostics available after a freeze. */
AtGuideBootDecision at_guide_boot_decide(AtGuideGuard *g,
					 AtGuideMode requested);
/* Mark the risky phase for a patch at this mode (probe is
 * read-only and never risky); clears that mode's exercised
 * bit so a previous boot's exercise cannot clear this one.
 * False when the mode must not patch (off/probe/blacklisted/
 * safe). */
bool at_guide_guard_begin_risky(AtGuideGuard *g, AtGuideMode mode);
/* Record that the risky hook was exercised at this mode.
 * True when the persisted state changed (shell persists). */
bool at_guide_guard_mark_exercised(AtGuideGuard *g, AtGuideMode mode);
/* Timed clear gate (P0-1): risky mode matches, exercised bit
 * set, patched-and-alive >= AT_GUIDE_STABLE_CLEAR_MS and
 * >= AT_GUIDE_EXERCISED_STABLE_MS since the exercise. */
bool at_guide_guard_clear_due(const AtGuideGuard *g, AtGuideMode mode,
			      uint32_t patched_elapsed_ms,
			      uint32_t exercised_elapsed_ms);
/* Verified-unpatch clear: risky=0, strikes=0, exercised=0,
 * blacklist preserved. Only for nothing-patched or a
 * verified instant-disable unpatch, never for time alone. */
void at_guide_guard_stable_clear(AtGuideGuard *g);

/* Patch gate: mode row/panel, settle elapsed, title handle
 * seen and stable long enough. Probe is due at
 * AT_GUIDE_PROBE_MS regardless of title (read-only). */
bool at_guide_install_due(AtGuideMode mode, uint32_t elapsed_ms,
			  uint32_t title_stable_ms, bool title_seen);
/* True when a failed (no-image) probe attempt may retry:
 * attempts_done is the count including the failed one. */
bool at_guide_probe_should_retry(uint32_t attempts_done);

/* ---- hud import thunk/slot scan (read-only probe) ----
 * A loaded XEX import thunk is 16 bytes:
 *   lis r11, hi(target) ; ori r11, r11, lo(target) ;
 *   mtctr r11 ; bctr
 * and its import slot is a plain pointer word == target.
 * The scanner walks a word array (hud image, shell-checked
 * page by page) and classifies every thunk site: target
 * equal to a watched stock address (attributable to that
 * ordinal), target inside the xam image (some other stock
 * import), or target anywhere else (foreign: already hooked
 * by PeerSlop/another plugin, ordinal unattributable).
 * Slot words equal to a watched address are counted too. */
#define AT_GUIDE_WATCH_COUNT 3u /* 714, 745, 421 */
#define AT_GUIDE_MAX_SITES 4u	/* patchable sites per ordinal */
#define AT_GUIDE_MAX_FOREIGN 8u /* foreign sites kept for log */

typedef struct {
	uint32_t offset; /* byte offset in the scanned image */
	uint32_t target; /* thunk/slot target address */
} AtGuideSite;

typedef struct {
	/* Stock-matched thunk sites per watched ordinal. */
	AtGuideSite sites[AT_GUIDE_WATCH_COUNT][AT_GUIDE_MAX_SITES];
	uint32_t site_count[AT_GUIDE_WATCH_COUNT];
	uint32_t site_overflow[AT_GUIDE_WATCH_COUNT]; /* >MAX seen */
	uint32_t slot_count[AT_GUIDE_WATCH_COUNT];
	AtGuideSite foreign[AT_GUIDE_MAX_FOREIGN];
	uint32_t foreign_count; /* kept (<= MAX) */
	uint32_t foreign_total; /* all foreign thunk sites */
	uint32_t thunk_total;	/* all thunk-pattern sites */
	uint32_t xam_thunk_total; /* thunks into xam (stock-ish) */
	/* Thunks into the kernel range are stock kernel imports,
	 * NOT foreign-hook evidence (P1): counted apart and
	 * excluded from foreign_total. Same for hud-internal. */
	uint32_t kernel_thunk_total;
	uint32_t hud_thunk_total;
} AtGuideScan;

/* Kernel address range excluded from foreign classification. */
#define AT_GUIDE_KERNEL_LO 0x80000000u
#define AT_GUIDE_KERNEL_HI 0x90000000u /* exclusive */

/* watch_addrs[i] is the resolved stock address for watched
 * ordinal i (0 = unresolved, never matches). hud_base/size
 * and xam_base/size classify stock-ish/kernel/hud thunks;
 * pass size 0 when unknown, then only exact watched matches
 * and kernel-range targets are non-foreign. Counts saturate
 * instead of wrapping. */
void at_guide_scan_image(const uint32_t *words, uint32_t word_count,
			 const uint32_t watch_addrs[AT_GUIDE_WATCH_COUNT],
			 uint32_t hud_base, uint32_t hud_size,
			 uint32_t xam_base, uint32_t xam_size,
			 AtGuideScan *out);
/* Patchable = at least one stock site and no overflow.
 * Overflow refuses the ordinal outright (P1): patching a
 * subset of sites would leave unhooked paths inconsistent. */
bool at_guide_scan_patchable(const AtGuideScan *scan, uint32_t idx);

/* ---- chaining decision (P0-2) ----
 * FOREIGN chaining is allowed ONLY with import-directory
 * proof that this exact thunk site/slot belongs to this
 * exact ordinal and currently targets the foreign address:
 * a plausible pointer alone proves nothing (title memory,
 * kernel, data). Real hud AND xam image sizes are mandatory
 * and stock must resolve inside xam; stock=0 refuses.
 * Without proof a non-stock target refuses: never clobber,
 * never chain an unattributable pointer. */
typedef struct {
	uint32_t ordinal;    /* watched ordinal proven */
	uint32_t thunk_site; /* hud thunk address */
	uint32_t slot_addr;  /* hud import slot address */
	uint32_t slot_value; /* word read from the slot */
	uint32_t target;     /* current thunk target */
	uint32_t stock;	     /* resolved stock address */
} AtGuideImportProof;

typedef enum {
	AT_GUIDE_CHAIN_STOCK = 0, /* target == stock: patch+chain */
	AT_GUIDE_CHAIN_FOREIGN,	  /* proven foreign: patch+chain */
	AT_GUIDE_CHAIN_REFUSE	  /* do not touch */
} AtGuideChain;

typedef enum {
	AT_GUIDE_REFUSE_NONE = 0,
	AT_GUIDE_REFUSE_NULL,
	AT_GUIDE_REFUSE_UNALIGNED,
	AT_GUIDE_REFUSE_IMPLAUSIBLE,
	AT_GUIDE_REFUSE_HUD_INTERNAL,
	AT_GUIDE_REFUSE_XAM_OTHER,
	AT_GUIDE_REFUSE_SELF,
	AT_GUIDE_REFUSE_NO_STOCK,      /* stock unresolved (0) */
	AT_GUIDE_REFUSE_NO_IMAGE,      /* hud/xam size unknown */
	AT_GUIDE_REFUSE_STOCK_OUTSIDE_XAM,
	AT_GUIDE_REFUSE_FOREIGN_UNPROVEN /* no import-dir proof */
} AtGuideRefuseReason;

/* proof may be NULL (no import-directory walk yet): then
 * only STOCK can pass. When non-NULL it must be internally
 * consistent (ordinal watched, site+slot inside hud, slot
 * value == target == proof target, proof stock == stock). */
AtGuideChain at_guide_chain_decide(uint32_t target, uint32_t stock,
				   uint32_t hud_base, uint32_t hud_size,
				   uint32_t xam_base, uint32_t xam_size,
				   const AtGuideImportProof *proof,
				   AtGuideRefuseReason *reason_out);
const char *at_guide_refuse_name(AtGuideRefuseReason reason);

/* ---- intercept suppress gate (P0-3) ----
 * Panel mode suppresses ONLY a pinned signature: Guide UI
 * open AND caller inside the pinned hud caller range AND
 * masked args equal. The signature starts UNPINNED (row-mode
 * logs of caller/args/ui_active pin it); unpinned means
 * log + chain, never suppress, whatever the context. */
typedef struct {
	bool pinned;
	uint32_t caller_lo; /* hud caller range [lo, hi) */
	uint32_t caller_hi;
	uint32_t arg_mask;  /* bit i: args[i] must match */
	uint32_t arg_values[AT_GUIDE_ARG_COUNT];
} AtGuideSignature;

typedef struct {
	AtGuideMode mode;
	uint32_t ordinal;
	bool guide_ui_active;
	/* Panel readiness (P1): suppressing the stock launch
	 * into a panel that cannot draw (overlay backend
	 * unproven, overlay_draw_ok=0) or cannot swallow
	 * input (no input hook; A would double-act in the
	 * Guide/title) strands the user on a dead Media row.
	 * Both must be true before any suppress, however
	 * pinned the signature is. */
	bool overlay_ready;
	bool input_ready;
	uint32_t caller; /* return address in hud */
	uint32_t args[AT_GUIDE_ARG_COUNT];
	const AtGuideSignature *signature; /* NULL = unpinned */
} AtGuideSuppressContext;

typedef enum {
	AT_GUIDE_SUPPRESS_YES = 0,
	AT_GUIDE_SUPPRESS_NOT_PANEL,
	AT_GUIDE_SUPPRESS_NOT_421,
	AT_GUIDE_SUPPRESS_GUIDE_CLOSED,
	AT_GUIDE_SUPPRESS_UNPINNED,
	AT_GUIDE_SUPPRESS_NO_OVERLAY,
	AT_GUIDE_SUPPRESS_NO_INPUT,
	AT_GUIDE_SUPPRESS_CALLER_MISMATCH,
	AT_GUIDE_SUPPRESS_ARGS_MISMATCH
} AtGuideSuppressReason;

/* True = suppress stock action and open the panel. */
bool at_guide_suppress_decide(const AtGuideSuppressContext *ctx,
			      AtGuideSuppressReason *reason_out);
const char *at_guide_suppress_reason_name(AtGuideSuppressReason r);
/* The shipped signature: unpinned until row logs pin it. */
const AtGuideSignature *at_guide_default_signature(void);

/* Panel-open gate (P1), checked again on the plugin thread
 * when a suppressed hit is drained: panel mode + pinned
 * signature + Guide still open + overlay can draw + input
 * can be swallowed. Anything less must not open an
 * invisible/double-act panel (the hook gate above already
 * refused to suppress in that state, so this is defence
 * in depth for readiness dropping between hit and poll).
 * Returns true to open; *reason_out (may be NULL) reuses
 * the suppress reasons. */
bool at_guide_panel_open_gate(AtGuideMode mode, bool signature_pinned,
			      bool guide_ui_active,
			      bool overlay_ready, bool input_ready,
			      AtGuideSuppressReason *reason_out);

/* Single-word PPC b (branch, LK=0) from site to target:
 * true + *word_out when both are 4-aligned and the signed
 * 24-bit word displacement fits (+/-32 MiB). Patching a
 * hud thunk with this one aligned word store is atomic
 * against a concurrent hud thread: it sees the stock
 * lis/ori/mtctr/bctr or the b to the hook, never a torn
 * hi/lo pair (the old spin-trap sequence still tore for a
 * thread already past lis). LR is untouched, exactly as
 * the stock thunk leaves it. False = do not patch that
 * site at all; there is no safe two-word retarget without
 * quiescing hud, and a refused site keeps stock behaviour. */
bool at_guide_branch_word(uint32_t site, uint32_t target,
			  uint32_t *word_out);

/* 1 Hz flag re-read validity (P1): compare against the
 * REQUESTED mode latched at boot, never the effective
 * mode. A blacklist-downgraded boot (panel requested, row
 * effective) must not read its own unchanged flag as a
 * mode change and self-disable. Any edit/delete/invalid
 * still disables; nothing here can escalate. */
bool at_guide_flag_unchanged(AtGuideMode requested, AtGuideMode now,
			     bool valid);

/* Hit-ring drain cap per poll (P1): logging + exercised
 * marking per hit must not let a burst (ring 16, refilled
 * by hud) stall the pump; leftovers drain next poll. */
#define AT_GUIDE_HIT_DRAIN_MAX 8u
/* Guard persist retry backoff (P1): persist is a
 * multi-dir write+verify on the pump thread and the home
 * write alone used to retry 10x500 ms inside the shim
 * (4.5 s block). The shell now makes ONE attempt per
 * call and retries exercised/stable-clear persists only
 * on this schedule, latching off after
 * AT_GUIDE_PERSIST_MAX_FAILURES so a dead drive cannot
 * stall every poll forever. */
#define AT_GUIDE_PERSIST_RETRY_BASE_MS 5000u
#define AT_GUIDE_PERSIST_RETRY_MAX_MS 120000u
#define AT_GUIDE_PERSIST_MAX_FAILURES 8u
bool at_guide_persist_retry_due(uint32_t failures,
				uint32_t last_try_ms, uint32_t now_ms);

/* ---- panel model + navigation ----
 * Reuses ui_model's Metro screen (white bg, #76BC21, grey
 * rows, lowercase titles, green phone tile, download,
 * upload+ping, reconnect/details/turn off) built from the
 * status snapshot, which is the single source of truth: a
 * stale snapshot or a reverted forwarding latch renders
 * honestly (STALE / "forwarding is off"), never stale
 * ONLINE. Footer adds X (turn off/on shortcut) to A/B/Y. */
typedef enum {
	AT_GUIDE_PANEL_CLOSED = 0,
	AT_GUIDE_PANEL_MAIN,
	AT_GUIDE_PANEL_DETAILS
} AtGuidePanelPage;

typedef enum {
	AT_GUIDE_BTN_NONE = 0,
	AT_GUIDE_BTN_A,
	AT_GUIDE_BTN_B,
	AT_GUIDE_BTN_Y,
	AT_GUIDE_BTN_X,
	AT_GUIDE_BTN_UP,
	AT_GUIDE_BTN_DOWN
} AtGuideButton;

typedef enum {
	AT_GUIDE_ACT_NONE = 0,
	AT_GUIDE_ACT_RECONNECT,	    /* -> status command */
	AT_GUIDE_ACT_FORWARDING_OFF,/* -> status command */
	AT_GUIDE_ACT_FORWARDING_ON, /* -> status command */
	AT_GUIDE_ACT_LAUNCH_MANAGER,/* details row A (shell logs
				       until launch path proven) */
	AT_GUIDE_ACT_CLOSE	    /* panel closed by this event */
} AtGuidePanelAction;

typedef enum {
	AT_GUIDE_CLOSE_NONE = 0,
	AT_GUIDE_CLOSE_BUTTON,	  /* B on main */
	AT_GUIDE_CLOSE_PHONE_GONE,/* unplug while open */
	AT_GUIDE_CLOSE_TITLE,	  /* title switch while open */
	AT_GUIDE_CLOSE_DISABLED,  /* instant disable */
	AT_GUIDE_CLOSE_GUIDE,	  /* Guide closed under panel */
	AT_GUIDE_CLOSE_TIMEOUT	  /* inactivity timeout */
} AtGuideCloseReason;

typedef struct {
	AtGuidePanelPage page;
	uint32_t selected; /* menu row, wraps */
	AtGuideCloseReason last_close;
	uint32_t opens;
	uint32_t closes;
	uint32_t opened_ms;
	uint32_t last_activity_ms;
	bool saw_guide_active; /* Guide-open seen while open */
} AtGuidePanel;

void at_guide_panel_init(AtGuidePanel *p);
/* Open (or re-open to main) from an intercept hit. */
void at_guide_panel_open(AtGuidePanel *p);
void at_guide_panel_open_at(AtGuidePanel *p, uint32_t now_ms);
/* Open with saw_guide_active initialised from the hit that
 * opened it (suppress required Guide open): if the Guide
 * closes before the first tick, that tick must close the
 * panel instead of leaving it up until timeout (P1). */
void at_guide_panel_open_at_ex(AtGuidePanel *p, uint32_t now_ms,
			       bool saw_guide_active);
/* Timed safety tick (P0-4): closes on phone-gone, title
 * switch, Guide-close (UI was active, now is not) and
 * inactivity timeout. Wrap-safe. ACT_CLOSE when it closed. */
AtGuidePanelAction at_guide_panel_tick(AtGuidePanel *p, uint32_t now_ms,
				       bool phone_present,
				       bool title_changed,
				       bool guide_ui_active);
/* Close safely from any page; no-op when already closed. */
AtGuidePanelAction at_guide_panel_close(AtGuidePanel *p,
					AtGuideCloseReason reason);
/* One button edge. Input is honoured only while open:
 * buttons in CLOSED state are ignored (ACT_NONE). A selects
 * (reconnect/details/turn off|on via ui_model's action map),
 * B backs out (details->main->closed), Y jumps to details,
 * X toggles forwarding off/on directly, UP/DOWN move. */
AtGuidePanelAction at_guide_panel_button(AtGuidePanel *p,
					 AtGuideButton btn,
					 const AtStatusSnapshot *snap,
					 bool stale);
/* Same, stamping activity for the inactivity timeout. */
AtGuidePanelAction at_guide_panel_button_at(AtGuidePanel *p,
					    AtGuideButton btn,
					    const AtStatusSnapshot *snap,
					    bool stale, uint32_t now_ms);
/* v8.2 hysteresis view: SUSPECT renders last-good but the
 * strict command gate still applies (menu_action_ex). */
AtGuidePanelAction at_guide_panel_button_at_ex(
	AtGuidePanel *p, AtGuideButton btn,
	const AtStatusSnapshot *snap, AtUiFreshnessView view,
	uint32_t now_ms);
/* Phone/title safety: call with current facts while open;
 * closes (ACT_CLOSE) when the phone vanished or the title
 * changed under the panel. title_changed is the shell's
 * handle comparison; phone_present is device presence. */
AtGuidePanelAction at_guide_panel_guard(AtGuidePanel *p,
					bool phone_present,
					bool title_changed);

/* Status command for a panel action (NONE when local). */
AtStatusCommand at_guide_action_command(AtGuidePanelAction action);

/* ---- input focus (P0-4) ----
 * Button bits mirror INPUT_GAMEPAD (xsdk kernel.h). The
 * swallow mask is the decision a future input hook applies;
 * the shell poller uses the same mask to filter edges, and
 * logs honestly that no input hook exists yet. Open panel:
 * DPad/A/B/Y/X only -- never Guide, Start, Back, shoulders,
 * thumb clicks (triggers/sticks are not button bits and are
 * never swallowed). Closed: swallow nothing. */
#define AT_GUIDE_PAD_DPAD_UP 0x0001u
#define AT_GUIDE_PAD_DPAD_DOWN 0x0002u
#define AT_GUIDE_PAD_DPAD_LEFT 0x0004u
#define AT_GUIDE_PAD_DPAD_RIGHT 0x0008u
#define AT_GUIDE_PAD_START 0x0010u
#define AT_GUIDE_PAD_BACK 0x0020u
#define AT_GUIDE_PAD_LEFT_THUMB 0x0040u
#define AT_GUIDE_PAD_RIGHT_THUMB 0x0080u
#define AT_GUIDE_PAD_LEFT_SHOULDER 0x0100u
#define AT_GUIDE_PAD_RIGHT_SHOULDER 0x0200u
#define AT_GUIDE_PAD_GUIDE 0x0400u
#define AT_GUIDE_PAD_A 0x1000u
#define AT_GUIDE_PAD_B 0x2000u
#define AT_GUIDE_PAD_X 0x4000u
#define AT_GUIDE_PAD_Y 0x8000u
#define AT_GUIDE_PAD_SWALLOW_MASK					\
	(AT_GUIDE_PAD_DPAD_UP | AT_GUIDE_PAD_DPAD_DOWN |		\
	 AT_GUIDE_PAD_DPAD_LEFT | AT_GUIDE_PAD_DPAD_RIGHT |		\
	 AT_GUIDE_PAD_A | AT_GUIDE_PAD_B | AT_GUIDE_PAD_X |		\
	 AT_GUIDE_PAD_Y)
uint16_t at_guide_input_swallow_mask(bool panel_open, uint16_t buttons);

/* Edge detection seeded at open / pad switch, so a button
 * held across open (the A that selected the row) or across
 * close never leaks a fresh press. Pad index is tracked:
 * edges from a different pad reseed and report nothing. */
typedef struct {
	uint16_t prev;
	uint32_t pad_index;
	bool seeded;
} AtGuideInputEdges;
void at_guide_input_seed(AtGuideInputEdges *e, uint32_t pad_index,
			 uint16_t buttons);
uint16_t at_guide_input_edges(AtGuideInputEdges *e, uint32_t pad_index,
			      uint16_t buttons);

/* ---- hook hit ring + panel action queue (P0-5) ----
 * Hooks do counters/ring only: no log, no file I/O, no
 * command execution in hook context. The plugin thread
 * drains the ring (logging discriminators) and the action
 * queue (applying commands via the ui command path). */
#define AT_GUIDE_HIT_RING_SIZE 16u /* power of two */
typedef struct {
	volatile uint32_t seq; /* published last; 0 = empty */
	uint32_t ordinal;
	uint32_t caller;
	uint32_t args[AT_GUIDE_ARG_COUNT];
	bool guide_ui_active;
	bool suppressed;
	uint32_t suppress_reason; /* AtGuideSuppressReason */
} AtGuideHit;
typedef struct {
	AtGuideHit entries[AT_GUIDE_HIT_RING_SIZE];
	volatile uint32_t head; /* next claim (hook side) */
	uint32_t tail;		/* next drain (plugin thread) */
	uint32_t dropped;	/* overwritten before drain */
} AtGuideHitRing;
void at_guide_hit_ring_init(AtGuideHitRing *r);
/* Hook-safe: claim, fill, publish. No allocation/log/IO. */
void at_guide_hit_ring_push(AtGuideHitRing *r, const AtGuideHit *hit);
/* Plugin thread: false when empty/not-yet-published. Skips
 * (and counts) entries overwritten by a burst. */
bool at_guide_hit_ring_pop(AtGuideHitRing *r, AtGuideHit *out);

#define AT_GUIDE_ACTION_QUEUE_SIZE 4u
typedef struct {
	AtGuidePanelAction items[AT_GUIDE_ACTION_QUEUE_SIZE];
	uint32_t head, tail, count, dropped;
} AtGuideActionQueue;
void at_guide_action_queue_init(AtGuideActionQueue *q);
bool at_guide_action_queue_push(AtGuideActionQueue *q,
				AtGuidePanelAction action);
bool at_guide_action_queue_pop(AtGuideActionQueue *q,
			       AtGuidePanelAction *out);

/* ---- overlay draw list ----
 * The panel as flat draw commands in a 1280x720 space, so
 * the overlay backend (VdSwap packets, once its prologue is
 * pinned) only rasterises; layout is host-tested here.
 * White full-height panel on the right (Guide blade side),
 * green phone tile, grey stat/menu rows, green selection,
 * A/B/Y/X footer. */
#define AT_GUIDE_DRAW_W 1280u
#define AT_GUIDE_DRAW_H 720u
#define AT_GUIDE_DRAW_MAX 64u

typedef enum {
	AT_GUIDE_DRAW_RECT = 0,
	AT_GUIDE_DRAW_TEXT
} AtGuideDrawKind;

typedef struct {
	AtGuideDrawKind kind;
	uint32_t x, y, w, h; /* rect bounds / text origin+box */
	uint32_t color;	     /* ARGB (ui_model palette) */
	uint32_t scale;	     /* text scale 1..4, rect: 0 */
	char text[72];	     /* text only, "" for rect */
} AtGuideDrawCmd;

/* Build the draw list for the panel's current page from the
 * status snapshot (NULL/stale render honestly via ui_model).
 * notice may be NULL/"" (command ack line). Returns the
 * command count (<= AT_GUIDE_DRAW_MAX, <= cap). */
uint32_t at_guide_build_draw(const AtGuidePanel *p,
			     const AtStatusSnapshot *snap, bool stale,
			     const char *notice,
			     AtGuideDrawCmd *out, uint32_t cap);
uint32_t at_guide_build_draw_ex(const AtGuidePanel *p,
				const AtStatusSnapshot *snap,
				AtUiFreshnessView view,
				uint32_t age_ms, const char *notice,
				AtGuideDrawCmd *out, uint32_t cap);

#endif
