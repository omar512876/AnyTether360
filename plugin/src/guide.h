// SPDX-License-Identifier: GPL-3.0-or-later
// Guide -> Settings entry, pure logic (host-tested, no I/O).
// Omar retargeted Media -> Settings 2026-12-23. No Guide
// extension API exists: repurpose a stock Settings entry by intercepting
// hud.xex imports of xam ordinals 714/745/421/420. Flag-gated
// (anytether_guide.txt, default OFF), boot-guarded, refuses to
// patch anything it cannot attribute. Modes: 0/off nothing,
// 1/probe read-only scan, 2/row intercept+log+always chain,
// 3/panel suppress xam@421 only on a pinned signature (currently
// unpinned, so panel logs+chains like row; 714/745/420 always
// chain, log only). Flag token "row-reset" = row plus a
// one-time explicit guard reset at boot (see boot guard).
// 4/xui (v8.8) read-only hud XUI row-addition probe: dump
// Settings-label strings/pointers/list candidates when the
// Guide opens; never patches, never risky, not blacklisted
// by row/panel strikes (Omar wants an EXTRA row below System
// Settings named Tether360Manager, not an overwrite; the
// configapp overwrite route was rejected and restored).
#ifndef TETHER360_GUIDE_H
#define TETHER360_GUIDE_H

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
	AT_GUIDE_PANEL = 3,
	AT_GUIDE_XUI = 4, /* read-only XUI probe, never patches */
	AT_GUIDE_XUI_COPY = 5, /* identical-scene-copy patch-probe */
	AT_GUIDE_XUI_ROW = 6 /* modified-scene row-add candidate:
			      * clone btnSystemSettings segment as
			      * btnTether360Manager below System
			      * Settings. Risky, boot-guarded,
			      * deploy only with Omar approval. */
} AtGuideMode;

/* Parse flag content: one token, case-insensitive, surrounding
 * whitespace ignored: "0"/"off", "1"/"probe", "2"/"row",
 * "3"/"panel", "4"/"xui", "5"/"xui-copy", "6"/"xui-row", plus "row-reset" / "xui-row-reset" (ROW / XUI_ROW +
 * *guard_reset=true in
 * the _ex form: explicit Nor/Omar FTP-set one-time guard
 * reset, applied only at the boot decision). No other
 * *-reset token exists. Anything else (including empty) is
 * OFF with *valid=false so the shell can log the bad content
 * once. valid / guard_reset may be NULL. */
AtGuideMode at_guide_parse_mode(const char *buf, uint32_t len,
				bool *valid);
AtGuideMode at_guide_parse_mode_ex(const char *buf, uint32_t len,
				   bool *valid, bool *guard_reset);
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
 * only editing/deleting the guard file, or the explicit
 * "row-reset" / "xui-row-reset" flag token at boot,
 * lifts it. Copies in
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
	bool guard_reset_applied; /* reset token cleared guard */
} AtGuideBootDecision;

/* Consume a leftover risky marker into strikes+blacklist
 * (mutates *g; shell persists it), then decide the effective
 * mode: safe mode forces OFF; a blacklisted request downgrades
 * to the highest allowed mode below it (panel->row->probe),
 * keeping diagnostics available after a freeze. */
AtGuideBootDecision at_guide_boot_decide(AtGuideGuard *g,
					 AtGuideMode requested);
/* As above, plus the explicit one-time guard reset: only
 * honoured when requested == ROW ("row-reset") or
 * XUI_ROW ("xui-row-reset"); effective = requested.
 * A leftover risky marker is still consumed and reported
 * (strike_added/strike_exercised) first; then strikes and
 * blacklist are cleared, safe mode lifted, effective = ROW.
 * Plain row (guard_reset=false) is unchanged. The shell
 * persists the cleared guard and rewrites the flag to plain
 * "row" so the reset cannot re-apply on later boots. */
AtGuideBootDecision at_guide_boot_decide_ex(AtGuideGuard *g,
					    AtGuideMode requested,
					    bool guard_reset);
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
#define AT_GUIDE_WATCH_COUNT 4u /* 714, 745, 421, 420 (idx 0..3) */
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
	/* Slot sites kept (first AT_GUIDE_MAX_SITES) so the
	 * shell can patch a unique import-slot pointer when
	 * no thunk exists (probe v2 evidence 2026-12-23:
	 * hud IAT at hud+0x400, 745/421 unique slots). */
	AtGuideSite slot_sites[AT_GUIDE_WATCH_COUNT]
			      [AT_GUIDE_MAX_SITES];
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
/* Slot-patchable = exactly one slot word == stock, inside
 * the hud import-table region [hud+0x400, hud+0x800)
 * proven by the 2026-12-23 probe dump (230 contiguous
 * slots, 180 ordinal-matched, no duplicates). A unique
 * data word elsewhere never qualifies. */
#define AT_GUIDE_IAT_LO 0x400u
#define AT_GUIDE_IAT_HI 0x800u
bool at_guide_scan_slot_patchable(const AtGuideScan *scan,
				  uint32_t idx);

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
	 * Guide/title) strands the user on a dead Settings entry.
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
/* _ex also compares the row-reset bit exactly: editing
 * row <-> row-reset mid-boot is a change (disable), never
 * a silent arm/disarm of the reset. */
bool at_guide_flag_unchanged_ex(AtGuideMode requested,
				bool requested_reset,
				AtGuideMode now, bool now_reset,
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

/* ---- Settings entry target (Omar, 2026-12-23) ----
 * Guide -> Settings shows, in order: Preferences, Family
 * Settings, System Settings, Turn Off Console (screenshot
 * evidence 2026-12-23). Only Family Settings is a repurpose
 * candidate: Preferences is the everyday entry, System
 * Settings is essential (and the DashLaunch configapp
 * hijack target), Turn Off Console must never be touched.
 * Family Settings is rarely used on a homebrew console, but
 * it is still a real settings page: suppressing it requires
 * a pinned click signature AND a documented fallback that
 * restores stock behaviour (flag off / instant disable).
 * Until the probe/row logs pin which ordinal+caller+args a
 * Family Settings click produces, this stays inert: the
 * decision below refuses every entry. */
typedef enum {
	AT_GUIDE_SETTINGS_PREFERENCES = 0,
	AT_GUIDE_SETTINGS_FAMILY = 1,
	AT_GUIDE_SETTINGS_SYSTEM = 2,
	AT_GUIDE_SETTINGS_TURN_OFF = 3
} AtGuideSettingsEntry;

bool at_guide_settings_repurpose_ok(AtGuideSettingsEntry entry,
				    bool signature_pinned,
				    bool fallback_available);
const char *at_guide_settings_entry_name(AtGuideSettingsEntry entry);

/* ---- extended read-only probe (2026-12-23, probe v2) ----
 * First probe evidence: hud thunk scan found 0 sites for
 * 714/745/421, chain=stock, patch=none. hud may reach xam
 * through import slots (plain pointer words) or a path the
 * thunk pattern cannot see, so probe v2 dumps every hud
 * word whose value points into the xam image (import-slot
 * candidates), annotating the ordinal when the value
 * matches a resolved xam ordinal address. Still read-only,
 * patch=none, bounded: kept slots and log lines are capped,
 * totals/overflow are counted honestly. A slot candidate is
 * evidence, not attribution proof: data pointers into xam
 * match too, and nothing here authorises patching. */
#define AT_GUIDE_SLOT_MAX 256u /* kept/logged slot candidates */
#define AT_GUIDE_ORDINAL_TABLE_MAX 1024u /* resolved xam ordinals */

typedef struct {
	uint32_t ordinal;
	uint32_t addr; /* resolved stock address, 0 = unresolved */
} AtGuideOrdinalAddr;

typedef struct {
	uint32_t offset;  /* byte offset in the hud image */
	uint32_t value;	  /* word read: pointer into xam */
	uint32_t ordinal; /* matched xam ordinal, 0 = unknown */
} AtGuideSlot;

typedef struct {
	AtGuideSlot slots[AT_GUIDE_SLOT_MAX];
	uint32_t kept;	  /* <= AT_GUIDE_SLOT_MAX */
	uint32_t total;	  /* all xam-pointing words seen */
	uint32_t overflow; /* total - kept */
	uint32_t matched; /* kept slots with a known ordinal */
} AtGuideSlotDump;

/* First table entry with addr == value wins (shell builds
 * the table in ascending ordinal order, so aliases resolve
 * to the lowest ordinal). 0 when value is 0 or unmatched. */
uint32_t at_guide_ordinal_for_addr(const AtGuideOrdinalAddr *table,
				   uint32_t table_count, uint32_t addr);

/* Scan words for values inside [xam_base, xam_base+xam_size).
 * xam_size 0 or NULL inputs = empty dump. Counts saturate. */
void at_guide_scan_slots(const uint32_t *words, uint32_t word_count,
			 uint32_t xam_base, uint32_t xam_size,
			 const AtGuideOrdinalAddr *table,
			 uint32_t table_count, AtGuideSlotDump *out);

/* Guide open/close transitions, read-only: the shell polls
 * XamIsUIActive and feeds this tracker; events are logged
 * with timestamps so Omar's Settings clicks can be aligned
 * with slot/ordinal evidence. First sample seeds silently. */
typedef enum {
	AT_GUIDE_UI_NONE = 0,
	AT_GUIDE_UI_OPENED,
	AT_GUIDE_UI_CLOSED
} AtGuideUiEvent;

typedef struct {
	bool seeded;
	bool active;
	uint32_t opens;
	uint32_t closes;
	uint32_t last_change_ms;
	uint32_t open_since_ms;
} AtGuideUiTracker;

void at_guide_ui_tracker_init(AtGuideUiTracker *t);
/* Feed one sample. On CLOSED, *duration_ms (may be NULL)
 * is how long the Guide was open (wrap-safe). */
AtGuideUiEvent at_guide_ui_tracker_update(AtGuideUiTracker *t,
					  bool active, uint32_t now_ms,
					  uint32_t *duration_ms);

/* Click-attribution markers: the shell logs a numbered
 * marker for ANY button edge (raw pressed mask + raw
 * current buttons mask + pad) while the Guide is open, in
 * probe/row/panel. A/B-only markers captured nothing on
 * 2026-12-23 (markers=0, pad0 rc=0 buttons=0 at open), so
 * DPad/Start/Back/etc. edges are evidence too. Omar clicks
 * in a known order (Preferences, Family Settings, System
 * Settings; back out each time). Bounded per boot.
 * Triggers/sticks are not button bits and never marker. */
#define AT_GUIDE_MARKER_MAX 64u

typedef struct {
	uint32_t seq;	 /* 1-based marker number */
	uint32_t button; /* A/B when in pressed, else NONE */
	uint32_t pad;	 /* pad index the edge came from */
	uint32_t pressed; /* raw edge mask (INPUT_GAMEPAD bits) */
	uint32_t buttons; /* raw current buttons mask */
	uint32_t ms;
	bool ui_active;
} AtGuideMarker;

typedef struct {
	uint32_t seq;	  /* markers issued */
	uint32_t dropped; /* presses past AT_GUIDE_MARKER_MAX */
} AtGuideMarkerState;

void at_guide_marker_init(AtGuideMarkerState *s);
/* False (and dropped++) once the boot cap is reached.
 * _ex takes the raw edge/current masks; button is derived
 * (A wins over B when both edge together, else NONE). */
bool at_guide_marker_next(AtGuideMarkerState *s, uint32_t button,
			  uint32_t ms, bool ui_active,
			  AtGuideMarker *out);
bool at_guide_marker_next_ex(AtGuideMarkerState *s, uint32_t pad,
			     uint32_t pressed, uint32_t buttons,
			     uint32_t ms, bool ui_active,
			     AtGuideMarker *out);


/* ---- hud XUI row-addition probe (v8.8, read-only) ----
 * Evidence: Settings entries (Preferences / Family Settings /
 * System Settings / Turn Off Console) open internal hud XUI
 * scenes; watched launch ordinals 714/745/421/420 got zero
 * hits, markers zero, pads rc=1167 from plugin context.
 * Omar's target is an EXTRA row below System Settings named
 * Tether360Manager, not overwriting System Settings (the
 * DashLaunch configapp route was rejected and restored).
 * PeerSlop already adds a "Softmod Settings" row under
 * Guide -> Settings (research file), so a row-addition
 * mechanism exists on this console; where the Settings list
 * lives is the unknown. This probe only reads hud memory
 * when the Guide opens: label strings, pointers to them,
 * and 4-consecutive-pointer list candidates. Nothing here
 * authorises patching; a candidate is evidence, not proof.
 * Known limits: labels may live in compressed/localised XUI
 * resources or in heap outside the hud image, in which case
 * this scan honestly finds few/none and the next step is a
 * heap-side scan, not a patch. */
#define AT_GUIDE_XUI_LABEL_COUNT 6u
#define AT_GUIDE_XUI_STRING_MAX 96u  /* kept/logged string hits */
#define AT_GUIDE_XUI_PTR_MAX 64u     /* kept/logged pointer hits */
#define AT_GUIDE_XUI_ARRAY_MAX 32u   /* kept/logged list candidates */
#define AT_GUIDE_XUI_CTX_WORDS 8u    /* context words per hit */
#define AT_GUIDE_XUI_MAX_DUMPS 4u    /* dumps per boot, hard cap */
#define AT_GUIDE_XUI_FIRST_DELAY_MS 500u  /* after Guide open */
#define AT_GUIDE_XUI_SECOND_DELAY_MS 6500u /* Settings scene built */

/* Label indices: 0 Preferences, 1 Family, 2 System,
 * 3 Turn Off, 4 Settings, 5 Media. */
const char *at_guide_xui_label(uint32_t label);

typedef enum {
	AT_GUIDE_XUI_ENC_ASCII = 0,
	AT_GUIDE_XUI_ENC_UTF16BE = 1, /* PPC-native wide strings */
	AT_GUIDE_XUI_ENC_UTF16LE = 2
} AtGuideXuiEncoding;
const char *at_guide_xui_encoding_name(AtGuideXuiEncoding enc);

typedef struct {
	uint32_t offset;   /* byte offset in the hud image */
	uint32_t label;    /* label index above */
	uint32_t encoding; /* AtGuideXuiEncoding */
	uint32_t ctx_offset; /* byte offset of ctx[0] (aligned) */
	uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS]; /* BE words around hit */
} AtGuideXuiString;

typedef struct {
	AtGuideXuiString hits[AT_GUIDE_XUI_STRING_MAX];
	uint32_t kept;
	uint32_t total;    /* all matches, kept or not */
	uint32_t overflow; /* total - kept */
	uint32_t per_label_total[AT_GUIDE_XUI_LABEL_COUNT];
	uint32_t per_label_kept[AT_GUIDE_XUI_LABEL_COUNT];
} AtGuideXuiStringDump;

/* Scan raw image bytes for every label as ASCII, UTF-16BE
 * and UTF-16LE (substring match; overlapping labels such as
 * "System" inside "System Settings" both count). Context
 * words are big-endian-assembled from the bytes so host and
 * console logs agree. NULL/empty = empty dump. */
void at_guide_xui_scan_strings(const uint8_t *bytes, uint32_t len,
			       AtGuideXuiStringDump *out);

typedef struct {
	uint32_t offset;       /* byte offset of the pointer word */
	uint32_t value;        /* word read == hud_base+string_offset */
	uint32_t label;
	uint32_t string_offset;
	uint32_t ctx_offset;
	uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS];
} AtGuideXuiPtr;

typedef struct {
	AtGuideXuiPtr hits[AT_GUIDE_XUI_PTR_MAX];
	uint32_t kept;
	uint32_t total;
	uint32_t overflow;
} AtGuideXuiPtrDump;

/* Scan image words for exact pointers to a kept string hit
 * (value == hud_base + hit.offset). Exact-start only: a
 * pointer into the middle of a string is not counted. */
void at_guide_xui_scan_pointers(const uint32_t *words,
				uint32_t word_count,
				uint32_t hud_base,
				const AtGuideXuiStringDump *strings,
				AtGuideXuiPtrDump *out);

typedef struct {
	uint32_t offset; /* byte offset of the first pointer */
	uint32_t label[4];
	uint32_t string_offset[4];
	uint32_t distinct; /* distinct labels in the window */
	uint32_t ctx_offset;
	uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS];
} AtGuideXuiArray;

typedef struct {
	AtGuideXuiArray hits[AT_GUIDE_XUI_ARRAY_MAX];
	uint32_t kept;
	uint32_t total;
	uint32_t overflow;
} AtGuideXuiArrayDump;

/* Scan for 4 consecutive words each pointing at a kept
 * label string, with >=3 distinct labels (the Settings list
 * shape; cuts repeated-pointer noise). Overlapping windows
 * in a longer run each count. Candidate list structures
 * only: the real list may store ids/hashes, not pointers. */
void at_guide_xui_scan_arrays(const uint32_t *words,
			      uint32_t word_count,
			      uint32_t hud_base,
			      const AtGuideXuiStringDump *strings,
			      AtGuideXuiArrayDump *out);

/* v8.9: Settings entry table region found in v8.8 dump:
 * hud+0x1E00..0x2100 holds label + "Guide/Settings/<Entry>/"
 * ASCII pairs (Preferences/Family/System/TurnOff...).
 * Dump every printable ASCII string in the region and every
 * image word pointing into it: that locates the table base,
 * entry stride and any pointer array referencing entries. */
#define AT_GUIDE_XUI_TABLE_OFF 0x1D80u
#define AT_GUIDE_XUI_TABLE_LEN 0x480u
#define AT_GUIDE_XUI_TABLE_STR_MAX 96u
#define AT_GUIDE_XUI_TABLE_PTR_MAX 96u
typedef struct {
	uint32_t offset; /* byte offset of string start */
	uint32_t len;    /* printable run length */
	char text[64];   /* truncated, NUL-terminated */
} AtGuideXuiTableString;
typedef struct {
	AtGuideXuiTableString hits[AT_GUIDE_XUI_TABLE_STR_MAX];
	uint32_t kept, total, overflow;
} AtGuideXuiTableStringDump;
void at_guide_xui_scan_table_strings(const uint8_t *bytes,
				     uint32_t len,
				     AtGuideXuiTableStringDump *out);
typedef struct {
	uint32_t offset; /* byte offset of pointer word */
	uint32_t value;  /* hud_base + target_offset */
	uint32_t target_offset;
	uint32_t ctx_offset;
	uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS];
} AtGuideXuiTablePtr;
typedef struct {
	AtGuideXuiTablePtr hits[AT_GUIDE_XUI_TABLE_PTR_MAX];
	uint32_t kept, total, overflow;
} AtGuideXuiTablePtrDump;
void at_guide_xui_scan_table_pointers(const uint32_t *words,
				      uint32_t word_count,
				      uint32_t hud_base,
				      AtGuideXuiTablePtrDump *out);

/* v8.10: v8.9 hardware dump proved the table region
 * (hud+0x1D80..0x2200) holds 57 packed label/path strings
 * and ZERO hud words point into it. Referencing code must
 * build addresses with PPC lis+ori/addi immediates (or the
 * strings are consumed via XUI resources). Scan hud words
 * for lis rD,hud_hi followed within 4 instructions by
 * ori/addi rD,rD,lo landing in the table region; also
 * count bare lis sites. Sites are evidence, not proof. */
#define AT_GUIDE_XUI_CODEREF_MAX 96u
typedef struct {
	uint32_t offset; /* byte offset of lis instruction */
	uint32_t target_offset; /* table-region offset built */
	uint32_t reg;
	uint32_t kind; /* 0=ori 1=addi */
	uint32_t ctx_offset;
	uint32_t ctx[AT_GUIDE_XUI_CTX_WORDS];
} AtGuideXuiCodeRef;
typedef struct {
	AtGuideXuiCodeRef hits[AT_GUIDE_XUI_CODEREF_MAX];
	uint32_t kept, total, overflow, lis_sites;
} AtGuideXuiCodeRefDump;
void at_guide_xui_scan_code_refs(const uint32_t *words,
				 uint32_t word_count,
				 uint32_t hud_base,
				 AtGuideXuiCodeRefDump *out);

/* v8.11: v8.10 hardware coderef dump found exactly ONE
 * reference into the table region: hud+0x10168, a
 * string-by-index getter (cmpwi r3,33; default hud+0x2328;
 * lbzx from byte table hud+0x1D98, index<<2). Dump that
 * function + byte table and find its callers: scan PPC
 * b/bl branch targets landing in a window around it, and
 * lis+ori/addi refs into the wider 0x1C00..0x2800 range.
 * Evidence only, patch=none. */
#define AT_GUIDE_XUI_BRANCH_MAX 96u
typedef struct {
	uint32_t offset; /* byte offset of branch instruction */
	uint32_t target_offset;
	uint32_t link; /* 1 = bl, 0 = b */
} AtGuideXuiBranchRef;
typedef struct {
	AtGuideXuiBranchRef hits[AT_GUIDE_XUI_BRANCH_MAX];
	uint32_t kept, total, overflow;
} AtGuideXuiBranchRefDump;
void at_guide_xui_scan_branch_refs(const uint32_t *words,
				   uint32_t word_count,
				   uint32_t lo_off, uint32_t hi_off,
				   AtGuideXuiBranchRefDump *out);
void at_guide_xui_scan_code_refs_range(const uint32_t *words,
				       uint32_t word_count,
				       uint32_t hud_base,
				       uint32_t lo_off, uint32_t hi_off,
				       AtGuideXuiCodeRefDump *out);

/* v8.12: v8.11 dump decoded the getter: idx<=33, byte
 * table hud+0x1D98 is identity*7, stub table hud+0x101A0,
 * 34 stubs of 7 words; each stub lis/addi-loads three
 * hud-relative string offsets (words 3,4,5) then bl.
 * Extract those offsets; 0 = not an addi word. */
#define AT_GUIDE_XUI_STUB_OFF 0x101A0u
#define AT_GUIDE_XUI_STUB_COUNT 34u
#define AT_GUIDE_XUI_STUB_WORDS 7u
bool at_guide_xui_stub_targets(const uint32_t *words,
			       uint32_t word_count,
			       uint32_t stub_index,
			       uint32_t out_off[3]);

/* v8.13: v8.12 stub dump maps index 17 = System
 * Settings (stub17 targets 0x20EC SettingsTab, 0x202C
 * "System Settings"), 16 Family, 15 Preferences, 14
 * Notifications, 18 Account Management, 19 Turn Off.
 * No getter caller loads li r3,14..18 directly, so the
 * Settings list is built by a loop/table elsewhere.
 * Scan for li r3,imm (0x38600000|imm) sites. */
#define AT_GUIDE_XUI_LI_MAX 64u
typedef struct { uint32_t offset; uint32_t imm; } AtGuideXuiLiRef;
typedef struct {
	AtGuideXuiLiRef hits[AT_GUIDE_XUI_LI_MAX];
	uint32_t kept, total, overflow;
} AtGuideXuiLiDump;
void at_guide_xui_scan_li_r3(const uint32_t *words,
			     uint32_t word_count,
			     uint32_t lo_imm, uint32_t hi_imm,
			     AtGuideXuiLiDump *out);

/* Dump scheduling gate: due time reached, Guide still open,
 * per-boot cap not exhausted. due_ms 0 = nothing scheduled. */
bool at_guide_xui_dump_due(uint32_t dumps_done, bool guide_open,
			   uint32_t now_ms, uint32_t due_ms);

/* Known xam ordinal names, clean-room from the open xsdk
 * imports list (59 names) plus 656 XNotifyQueueUI and the
 * 421 unknown-wmc-fallback label from prior research.
 * NULL = not identified; never guess a name in code. The
 * hud IAT dump (hud+0x400..0x7A4, 230 slots, 180 matched)
 * is mostly unidentified ordinals: no XUI/scene/list name
 * is known for any of them, which is itself the finding. */
const char *at_guide_ordinal_known_name(uint32_t ordinal);


/* ---- XUIZ archive entry lookup (pure, host-tested) ----
 * hud embeds a XUIZ archive (proven hud+0x20000, 17559):
 * header magic "XUIZ", u32be version=3, u32be total,
 * u32be 0, u32be name_table_len, u16be entry_count, then
 * entries [u32be size][u32be offset][u8 name_len][name][00];
 * scene data base = archive + 0x16 + name_table_len, entry
 * data at base + offset. All fields big-endian. The parser
 * validates header, entry bounds and cumulative offsets;
 * anything unexpected refuses (false), never guesses. */
#define AT_GUIDE_XUIZ_ARCHIVE_OFF 0x20000u
#define AT_GUIDE_XUIZ_HEADER_LEN 0x16u
typedef struct {
	uint32_t entry_off; /* entry start, archive-relative */
	uint32_t size;
	uint32_t offset;    /* data offset from data base */
	uint32_t data_off;  /* archive-relative data start */
} AtGuideXuizEntry;
/* Find name in archive bytes [0,len). False on any
 * malformation or absence; *out untouched on false. */
bool at_guide_xuiz_find(const uint8_t *arc, uint32_t len,
			const char *name, AtGuideXuizEntry *out);
/* Offset value that makes the loader read buffer_addr
 * instead: buffer_addr - (hud_base + archive_off +
 * header + name_table_len). False when the buffer is not
 * after the data base (offset must stay positive). */
bool at_guide_xuiz_offset_for_buffer(uint32_t hud_base,
				     uint32_t archive_off,
				     uint32_t name_table_len,
				     uint32_t buffer_addr,
				     uint32_t *out_offset);
/* Read name_table_len from a validated header; 0 = invalid. */
uint32_t at_guide_xuiz_name_table_len(const uint8_t *arc,
				      uint32_t len);

/* In-Guide panel (v8.23, Omar correction): no external
 * .xex launch. Clone is GuideMainSceneNavButton with
 * MainScenePressPath SmartGlassInfo.xur (like
 * Preferences -> Options.xur); that scene entry is
 * replaced by our panel buffer (SmartGlassInfo clone:
 * heading + two text labels + OK/back), texts updated
 * in place from plugin status. B/OK returns to Settings.
 * System Settings (DashCommand 47) stays stock. */
#define AT_GUIDE_PANEL_SCENE_NAME "SmartGlassInfo.xur"
#define AT_GUIDE_PANEL_SCENE_SIZE 0x560u

/* Build a modified Settings scene: clone the pinned
 * btnSystemSettings DATA segment as btnTether360Manager
 * "Tether360Manager" directly below System Settings.
 * Scenes without btnSystemSettings (Server) copy identical
 * with *added=false. Refuses unknown scene sizes/segments.
 * Clone opens the in-Guide panel scene; System Settings
 * and configapp are untouched. */
bool at_guide_xuib_add_tether_row(const uint8_t *scene,
				  uint32_t len, uint8_t *out,
				  uint32_t cap, uint32_t *out_len,
				  bool *added);

/* Brand the in-Guide panel host scene (v8.24): exact STRN
 * replacements heading "Xbox SmartGlass" -> "Tether360",
 * imgSmartGlass path -> stock network icon, imgTitle path
 * kept (shell patches that xam sharedres entry to the
 * whole Tether360 logo, box widened to 360x46 and
 * centered); internal ids kept. Refuses unless all three
 * exact strings are present, imgTitle VECT[4] is exactly
 * (156,70,0) and FLOT[13]/[14] are exactly 160/33. */
/* xam sharedres XUIZ archive (proven from xam CPU dump
 * 2026-12-23, kernel 17559): archive at xam+0x5BD980,
 * 152 entries; XboxSmartGlass_LogoTM.png size 0x5E5.
 * Shell patches only that entry size+offset to the custom
 * panel icon PNG in plugin memory; restore on flag off. */
#define AT_GUIDE_XAM_SHAREDRES_ARCHIVE_OFF 0x5BD980u
#define AT_GUIDE_PANEL_ICON_ENTRY_NAME "XboxSmartGlass_LogoTM.png"
#define AT_GUIDE_PANEL_ICON_ENTRY_SIZE 0x5E5u
bool at_guide_xuib_brand_panel(const uint8_t *scene,
			       uint32_t len, uint8_t *out,
			       uint32_t cap, uint32_t *out_len);

#endif
