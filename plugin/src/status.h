// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 status API (Track 2, visual interface): portable C99,
// host-tested, no allocation, no floating point, no I/O.
//
// Purpose: one snapshot type shared by the resident DashLaunch
// plugin (producer), the Manager title and the Guide ->
// Media -> AnyTether360 panel scene (consumers), plus the pure
// logic around it: state derivation from raw plugin facts, a
// windowed wrap-safe rate calculator, UI string formatting, and
// the versioned text formats used for IPC. The shell owns all
// actual file I/O and all hardware state; this layer only
// transforms values it is handed, so it can be tested on host
// and reused unchanged by plugin, Manager and Guide code.
//
// IPC design (plugin -> Manager / plugin -> Guide scene):
//   Files, not shared memory:
//     anytether_status.txt  plugin writes, Manager/Guide read
//     anytether_cmd.txt     Manager/Guide write, plugin reads
//   both in the plugin home directory (the folder beside
//   AnyTether360.log that the existing stage/alive/identity
//   files already use, so every consumer has exactly one known
//   place to look and FTP debugging keeps working).
//
//   Why not shared memory: the plugin, the Manager title and
//   the Guide (XAM/XUI) scene live in different address spaces /
//   title contexts. There is no known, proven shared-section
//   mechanism a DashLaunch plugin can publish that a title and
//   the Guide can both map, and inventing one would couple the
//   panel to plugin load addresses and lifetime (a stale pointer
//   after plugin unload or title switch is a freeze risk on a
//   console where freezes are the main failure mode). Files are
//   the proven pattern in this project already
//   (anytether_stage.txt, anytether_plugin_alive.txt,
//   anytether_identity.txt, anytether_disable.txt,
//   anytether_force_revert.txt), they survive title switches,
//   and at 1 Hz with a <1 KB payload the cost is negligible
//   next to forwarding. 1 s latency is fine for a status panel.
//
//   Atomicity: the writer serialises into a fixed buffer and
//   publishes with the shim's atomic write (write
//   "<name>.tmp", rename over "<name>"; v8.2: no flush for
//   this ephemeral file, rename retried periodically after
//   sharing refusals instead of latching off, and the
//   fallback overwrite is non-truncating FILE_OPEN_IF +
//   write-at-0 + set-EOF so a reader never sees an empty
//   file). The format also ends with an "end=1" sentinel, so
//   even a torn fallback overwrite is detected by the parser
//   and the consumer keeps its last good snapshot instead of
//   rendering half a state.
//
//   Freshness: updated_ms is the plugin's own tick (g_ms), not
//   a wall clock, so consumers must not compare it against
//   their own clock. Publish cadence is driven by the real
//   clock (ns_tick_ms) in the shell; g_ms remains the facts
//   clock inside the snapshot. A consumer detects a
//   dead/stale plugin by seq not advancing, with v8.2
//   hysteresis in ui_model (suspect >3 s, stale >8 s +
//   >=3 no-advance polls, commands gated at >3 s), and
//   detects a plugin restart by boot_id changing.
//
//   Commands: deletion of consumed files does not reliably
//   stick on this console (boot-guard lesson), so commands are
//   deduplicated by (boot_id, seq), never by deleting the file:
//   the Manager echoes the boot_id from the status it read and
//   a strictly increasing seq; the plugin ignores a command
//   whose boot_id is not its own (stale file from a previous
//   boot) or whose seq it has already processed, and
//   acknowledges the last processed command in the next status
//   snapshot (last_cmd_seq / last_cmd / last_cmd_result). The
//   plugin polls the command file from its own thread only
//   (never a DPC or forwarding hook), at the same 1 Hz cadence
//   as status publishing, and applies commands at a safe point
//   in that thread. Best-effort delete after consuming is fine
//   as cleanup but is never load-bearing.
//
//   Publishing cadence: throttled to 1 Hz, off the forwarding
//   path (plugin thread idle/pump loops only; never
//   rx_dispatch, tx_eth, netstack_rx_deliver or any hook), with
//   an immediate publish allowed on a state/reason change so
//   the panel reacts promptly to plug/unplug. See
//   at_status_should_publish().
//
// State model: ONLINE means the phone link itself is verified
// (DHCP ACK lease + gateway MAC + fresh gateway ping reply,
// the existing link gate). Whether title traffic is actually
// being forwarded over it is reported separately
// (forwarding_enabled / forwarding_active), because Flow B can
// also put the title on the phone subnet directly
// (title_phone_ip) and because the user can toggle forwarding
// off while the phone stays connected; folding forwarding into
// ONLINE would make "forwarding off" look like "connecting
// forever".
#ifndef ANYTETHER_STATUS_H
#define ANYTETHER_STATUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AT_STATUS_FORMAT_VERSION 1u
#define AT_STATUS_CMD_FORMAT_VERSION 1u
#define AT_STATUS_FILE_NAME "anytether_status.txt"
#define AT_STATUS_CMD_FILE_NAME "anytether_cmd.txt"
/* Serialised snapshot fits comfortably; writers use a fixed
 * stack/static buffer of this size, no allocation. */
/* v8.2: 1536 (was 1024) for the diag_publish_* counters;
 * plugin and Manager must be updated together, an old
 * Manager's 1 KB read buffer would reject the longer file
 * as oversized. */
#define AT_STATUS_TEXT_CAP 1536u
#define AT_STATUS_CMD_TEXT_CAP 256u
#define AT_STATUS_PHONE_NAME_CAP 32u
#define AT_STATUS_PUBLISH_INTERVAL_MS 1000u
/* Rate window: samples are taken at publish cadence (1 Hz);
 * the rate is computed over the oldest sample still inside
 * this window, which smooths 1 s bursts without lagging. */
#define AT_STATUS_RATE_WINDOW_MS 5000u
#define AT_STATUS_RATE_SAMPLES 8u
/* A gateway ping reply older than this means the phone link
 * is stale (mirrors the existing phone-freshness gate). */
#define AT_STATUS_PING_FRESH_MS 30000u

typedef enum {
	AT_STATUS_NO_PHONE = 0,    /* nothing claimed on USB */
	AT_STATUS_TETHERING_OFF,   /* phone present, no RNDIS */
	AT_STATUS_CONNECTING,      /* RNDIS/DHCP/ARP/ping in flight */
	AT_STATUS_ONLINE,          /* phone link verified */
	AT_STATUS_ERROR            /* parked/failed, see reason */
} AtStatusState;

/* Reason refines CONNECTING and ERROR (and TETHERING_OFF);
 * AT_STATUS_REASON_NONE for NO_PHONE and ONLINE. The same
 * codes double as the last-error code: when state is ERROR,
 * reason == last_error. */
typedef enum {
	AT_STATUS_REASON_NONE = 0,
	/* CONNECTING sub-steps, in session order. */
	AT_STATUS_REASON_USB_CONFIG,
	AT_STATUS_REASON_RNDIS_INIT,
	AT_STATUS_REASON_DHCP,
	AT_STATUS_REASON_ARP_GATEWAY,
	AT_STATUS_REASON_PING_GATEWAY,
	/* TETHERING_OFF. */
	AT_STATUS_REASON_NO_RNDIS,
	/* ERROR causes (mirror the shell's park/breadcrumb
	 * failure sites one-for-one). */
	AT_STATUS_REASON_USB_CONFIG_FAILED,
	AT_STATUS_REASON_ENDPOINT_FAILED,
	AT_STATUS_REASON_RNDIS_INIT_FAILED,
	AT_STATUS_REASON_MAC_QUERY_FAILED,
	AT_STATUS_REASON_FILTER_FAILED,
	AT_STATUS_REASON_DHCP_FAILED,
	AT_STATUS_REASON_TX_WEDGED,
	AT_STATUS_REASON_CTRL_WEDGED,
	AT_STATUS_REASON_LINK_STALE,
	AT_STATUS_REASON_SAFE_MODE,
	AT_STATUS_REASON_PLUGIN_DISABLED,
	/* Phone link verified but Stage C forwarding cannot
	 * carry title traffic this boot (v8 console evidence:
	 * boot-guard-disabled boot and post-auto-revert boot
	 * both rendered ONLINE while forwarding was dead).
	 * These make the state ERROR, never ONLINE. */
	AT_STATUS_REASON_FORWARDING_REVERTED,
	AT_STATUS_REASON_FORWARDING_DISABLED,
	AT_STATUS_REASON_FORWARDING_FAILED
} AtStatusReason;

/* Why Stage C forwarding is blocked, distinct from the user
 * turn-off latch (forwarding_enabled false by choice).
 * REVERTED is user-retryable from the panel (reconnect /
 * turn on re-arms); GUARD and ACTIVATION_FAILED need a
 * reboot, so the panel disables turn-on there. */
typedef enum {
	AT_STATUS_FWD_BLOCKED_NONE = 0,
	AT_STATUS_FWD_BLOCKED_GUARD,      /* boot guard / safe mode */
	AT_STATUS_FWD_BLOCKED_REVERTED,   /* 120 s auto-revert latch */
	AT_STATUS_FWD_BLOCKED_ACTIVATION_FAILED
} AtStatusForwardingBlocked;

/* Control requests, Manager/Guide -> plugin. Semantics when
 * wired in the shell (not implemented by this layer):
 *   RECONNECT: restart the phone session in place (teardown
 *     RNDIS session, re-run init/DHCP) without requiring an
 *     unplug; if the USB device cannot be re-driven, the
 *     plugin reports REJECTED and the panel prompts a replug.
 *   FORWARDING_ON: user wants title forwarding over the
 *     phone; plugin enables Stage C forwarding at the next
 *     safe point if the link gate is ready (boot guard still
 *     wins). Acknowledged OK when the request is accepted,
 *     not when forwarding is verified; the panel watches
 *     forwarding_active for that.
 *   FORWARDING_OFF: park forwarding to pass-through (existing
 *     teardown path) while keeping the phone session alive. */
typedef enum {
	AT_STATUS_CMD_NONE = 0,
	AT_STATUS_CMD_RECONNECT,
	AT_STATUS_CMD_FORWARDING_ON,
	AT_STATUS_CMD_FORWARDING_OFF
} AtStatusCommand;

typedef enum {
	AT_STATUS_CMD_RESULT_NONE = 0, /* no command processed yet */
	AT_STATUS_CMD_RESULT_OK,       /* accepted/applied */
	AT_STATUS_CMD_RESULT_IGNORED_STALE, /* wrong boot/old seq */
	AT_STATUS_CMD_RESULT_REJECTED       /* cannot do it now */
} AtStatusCommandResult;

/* Small diagnostic subset for the panel's advanced view.
 * Counters are copied from existing shell/NAT counters, never
 * maintained here. */
typedef struct {
	uint32_t rx_frames;       /* shell rx_frames */
	uint32_t tx_frames;       /* shell ns_tx_sent */
	uint32_t tx_dropped;      /* shell ns_tx_dropped */
	uint32_t nat_forwarded;   /* ns_nat.tx_nat_forwarded */
	uint32_t nat_delivered;   /* ns_nat.rx_data_delivered */
	uint32_t nat_no_mapping;  /* ns_nat.rx_no_mapping */
	bool verified_inbound;    /* shell ns_verified_inbound */
	/* v8.2 publish health (shell ui_poll + shim atomic
	 * write): successful/failed publishes, rename-over-
	 * existing refusals, fallback overwrites, worst
	 * inter-publish gap and worst publish write duration
	 * (real clock). Values are as of just before the
	 * publish carrying them. */
	uint32_t publish_count;
	uint32_t publish_fail;
	uint32_t publish_rename_fail;
	uint32_t publish_fallback;
	uint32_t publish_gap_max_ms;
	uint32_t publish_write_max_ms;
} AtStatusDiag;

/* The snapshot: everything the panel renders, nothing it has
 * to derive. IPv4 addresses are host-order uint32 (same
 * convention as eth.h/nat.h), 0 = unknown. Ping fields are
 * -1 = unknown/not measured yet. Byte totals are session
 * totals (since the current phone session started, reset on
 * a new session); session_bytes == down_bytes + up_bytes. */
typedef struct {
	uint32_t seq;         /* increments every publish */
	uint32_t boot_id;     /* changes every plugin start */
	uint32_t updated_ms;  /* plugin tick at publish */
	AtStatusState state;
	AtStatusReason reason;
	AtStatusReason last_error; /* most recent error, sticky */
	char phone_name[AT_STATUS_PHONE_NAME_CAP];
	uint16_t vid;
	uint16_t pid;
	uint8_t mac[6];       /* RNDIS MAC the phone assigned us */
	uint32_t plugin_ip;   /* plugin DHCP lease on phone link */
	uint32_t title_ip;    /* learned title (console) IP */
	uint32_t title_phone_ip; /* title IP if on phone subnet */
	uint32_t gateway;     /* phone gateway */
	uint32_t dns;         /* phone DNS (0 = use gateway) */
	uint32_t lease_remaining_s; /* 0 = unknown/expired */
	int32_t ping_gw_ms;       /* -1 = unknown */
	int32_t ping_internet_ms; /* -1 = unknown/not probed */
	uint64_t down_bytes;
	uint64_t up_bytes;
	uint64_t session_bytes;
	uint32_t down_bps;    /* windowed rate, bits per second */
	uint32_t up_bps;
	uint32_t nat_sessions; /* at_nat_mapping_count() */
	uint32_t uptime_s;     /* plugin uptime */
	uint32_t reconnects;   /* phone sessions after the first */
	bool forwarding_enabled; /* user/stage wants forwarding */
	bool forwarding_active;  /* Stage C actually carrying */
	AtStatusForwardingBlocked forwarding_blocked;
	uint32_t stage;          /* netstack stage 0/1/2/3 */
	uint32_t last_cmd_seq;
	AtStatusCommand last_cmd;
	AtStatusCommandResult last_cmd_result;
	AtStatusDiag diag;
} AtStatusSnapshot;

/* Raw facts the shell fills from its existing globals at
 * publish time. This is the ONLY input to state derivation,
 * which keeps at_status_derive_state() a pure function.
 * Field-to-shell mapping (current shell names):
 *   now_ms            g_ms
 *   uptime_s          g_ms / 1000
 *   device_present    device_present
 *   config_done       config_done
 *   rndis_found       rndis_parse_config_descriptor() ok
 *   rndis_ready       init + MAC query + filter set done
 *   dhcp_state        dhcp_state (0 idle 1 discover 2 offer
 *                     3 request 4 ack)
 *   gw_mac_known      gw_mac_known
 *   ping_seen         ping_seen
 *   ping_last_ms      ping_last_ms
 *   link_ready        g_ns_link_ready
 *   phone_fresh       ns_phone_fresh_now()
 *   ctrl_dead/tx_dead ctrl_dead / tx_dead
 *   error             set at the shell's park/breadcrumb
 *                     failure sites (config-fail, ep-open-
 *                     fail, rndis-init-fail, mac-query-fail,
 *                     set-filter-fail, dhcp-fail, TX wedged);
 *                     AT_STATUS_REASON_NONE otherwise. The
 *                     no-rndis park is NOT an error here: it
 *                     is rndis_found == false.
 *   safe_mode         boot guard safe mode / guard failure
 *   plugin_disabled   plugin_disabled()
 *   vid/pid           seen_vid / seen_pid
 *   mac               our_mac
 *   plugin_ip         conn_ip
 *   title_ip          ns_nat.cfg.title_ip
 *   title_phone_ip    ns_nat.cfg.title_phone_ip
 *   gateway/dns       dhcp_gateway / dhcp_dns
 *   dhcp_ack_seen/ms  dhcp_ack_seen / dhcp_ack_ms
 *   dhcp_lease_s      dhcp_lease_s
 *   ping_gw_ms        measured RTT, -1 until the shell
 *                     records a ping send tick
 *   ping_internet_ms  -1 until an internet probe exists
 *   down_counter32    rx_bytes (wraps, resets per session)
 *   up_counter32      future tx byte counter beside
 *                     ns_tx_seen in tx_eth(); 0 until added
 *   session_gen       device_gen (counter-reset guard)
 *   nat_sessions      at_nat_mapping_count(&ns_nat)
 *   reconnects        add_count ? add_count - 1 : 0
 *   forwarding_enabled g_netstack_enabled && g_ns_stage == 3
 *   forwarding_active g_netstack_active && g_link_active
 *   stage             g_ns_stage
 *   phone_name        USB product string when fetched, else
 *                     NULL/empty for the VID-based default
 *   last_cmd_*        shell's command-consumption state
 *   diag              existing counters, see AtStatusDiag */
typedef struct {
	uint32_t now_ms;
	uint32_t uptime_s;
	bool device_present;
	bool config_done;
	bool rndis_found;
	bool rndis_ready;
	uint8_t dhcp_state;
	bool gw_mac_known;
	bool ping_seen;
	uint32_t ping_last_ms;
	bool link_ready;
	bool phone_fresh;
	bool ctrl_dead;
	bool tx_dead;
	AtStatusReason error;
	bool safe_mode;
	bool plugin_disabled;
	uint16_t vid;
	uint16_t pid;
	uint8_t mac[6];
	uint32_t plugin_ip;
	uint32_t title_ip;
	uint32_t title_phone_ip;
	uint32_t gateway;
	uint32_t dns;
	bool dhcp_ack_seen;
	uint32_t dhcp_ack_ms;
	uint32_t dhcp_lease_s;
	int32_t ping_gw_ms;
	int32_t ping_internet_ms;
	uint32_t down_counter32;
	uint32_t up_counter32;
	uint32_t session_gen;
	uint32_t nat_sessions;
	uint32_t reconnects;
	bool forwarding_enabled;
	bool forwarding_active;
	AtStatusForwardingBlocked forwarding_blocked;
	uint32_t stage;
	const char *phone_name;
	uint32_t last_cmd_seq;
	AtStatusCommand last_cmd;
	AtStatusCommandResult last_cmd_result;
	AtStatusDiag diag;
} AtStatusFacts;

/* Tracker: rate window + wrap-safe byte accumulation + sticky
 * last error + publish sequence. One static instance in the
 * shell; updated only from the plugin thread at publish
 * cadence. No allocation. */
typedef struct {
	uint32_t boot_id;
	uint32_t seq;
	AtStatusReason last_error;
	/* Byte accumulation across 32-bit counter wrap. */
	bool counters_valid;
	uint32_t session_gen;
	uint32_t last_down32;
	uint32_t last_up32;
	uint64_t down_total;
	uint64_t up_total;
	/* Windowed rate samples (ring, oldest first via head). */
	struct {
		uint32_t t_ms;
		uint64_t down_total;
		uint64_t up_total;
	} samples[AT_STATUS_RATE_SAMPLES];
	uint32_t sample_head;  /* next slot to write */
	uint32_t sample_count;
	uint32_t down_bps;
	uint32_t up_bps;
	uint32_t last_update_ms;
	bool have_update;
	AtStatusState prev_state;
	AtStatusReason prev_reason;
	bool have_prev;
} AtStatusTracker;

void at_status_tracker_init(AtStatusTracker *tr, uint32_t boot_id);

/* Pure state derivation. Writes the reason (may be NULL).
 * Precedence: disabled/safe-mode, then no phone, then
 * tethering-off, then hard error / wedged, then online
 * (link gate + fresh), then link-stale error, then the
 * connecting sub-step the session is currently in. */
AtStatusState at_status_derive_state(const AtStatusFacts *facts,
				     AtStatusReason *reason_out);

/* Lease seconds remaining from the ACK tick; 0 when unknown
 * or expired. Wrap-safe in now_ms. */
uint32_t at_status_lease_remaining_s(bool ack_seen, uint32_t ack_ms,
				     uint32_t lease_s, uint32_t now_ms);

/* Build a snapshot from facts: derives state, accumulates
 * session bytes (wrap-safe, reset on session_gen change),
 * updates the windowed rates, fills every field. Call at
 * publish cadence from the plugin thread. Returns true when
 * state or reason changed since the previous snapshot built
 * by this tracker (shell may publish immediately then). */
bool at_status_build(AtStatusTracker *tr, const AtStatusFacts *facts,
		     AtStatusSnapshot *out);

/* 1 Hz publish throttle, wrap-safe. */
bool at_status_publish_due(uint32_t last_publish_ms, bool have_published,
			   uint32_t now_ms);
/* Publish when due, or immediately on a state/reason change
 * (prev may be NULL before the first publish). */
bool at_status_should_publish(const AtStatusSnapshot *prev,
			      const AtStatusSnapshot *next,
			      uint32_t last_publish_ms,
			      bool have_published, uint32_t now_ms);

/* ---- text IPC format (versioned key=value lines) ---- */
/* Serialise; returns byte length (excluding NUL) or 0 when
 * cap is too small (nothing partial is published then).
 * Format v1 example:
 *   anytether_status=1
 *   seq=42
 *   boot_id=1234567
 *   updated_ms=987654
 *   state=online
 *   reason=none
 *   last_error=none
 *   phone_name=Samsung phone
 *   vid=04e8
 *   pid=6864
 *   mac=02:11:22:33:44:55
 *   plugin_ip=10.20.30.24
 *   title_ip=192.168.1.50
 *   title_phone_ip=10.20.30.11
 *   gateway=10.20.30.1
 *   dns=10.20.30.1
 *   lease_remaining_s=3500
 *   ping_gw_ms=3
 *   ping_internet_ms=-1
 *   down_bytes=123456789
 *   up_bytes=1234567
 *   session_bytes=124691356
 *   down_bps=12400000
 *   up_bps=1200000
 *   nat_sessions=17
 *   uptime_s=3723
 *   reconnects=1
 *   forwarding_enabled=1
 *   forwarding_active=1
 *   stage=3
 *   last_cmd_seq=7
 *   last_cmd=forwarding_on
 *   last_cmd_result=ok
 *   diag_rx_frames=... (diag_* counters)
 *   end=1
 * Unknown keys are ignored by the parser (forward-compatible
 * within a version); a higher version is rejected. */
uint32_t at_status_serialize(const AtStatusSnapshot *snap,
			     char *buf, uint32_t cap);
/* Parse; false on malformed input (bad version, missing
 * header/end sentinel/state/seq, bad numbers, overflow).
 * On failure *out is left untouched. */
bool at_status_parse(const char *buf, uint32_t len,
		     AtStatusSnapshot *out);

typedef struct {
	uint32_t seq;     /* strictly increasing per boot_id */
	uint32_t boot_id; /* must match the status boot_id */
	AtStatusCommand cmd;
	/* Plugin tick (snapshot updated_ms) the sender based
	 * the decision on; 0 = unknown (old sender). A command
	 * first polled long after that tick is stale intent
	 * (Manager closed, plugin busy) and must not apply. */
	uint32_t based_on_ms;
} AtStatusCommandRequest;

/* Command expiry window from based_on_ms. The sender copies
 * a <=~4 s old snapshot tick and the plugin polls at 1 Hz,
 * so a live command is seen well inside this. */
#define AT_STATUS_CMD_MAX_AGE_MS 15000u

/* Command file v1:
 *   anytether_cmd=1
 *   seq=8
 *   boot_id=1234567
 *   cmd=reconnect
 *   end=1
 * cmd is one of reconnect / forwarding_on / forwarding_off. */
uint32_t at_status_cmd_serialize(const AtStatusCommandRequest *req,
				 char *buf, uint32_t cap);
bool at_status_cmd_parse(const char *buf, uint32_t len,
			 AtStatusCommandRequest *out);
/* Dedupe rule for the plugin: true when this request should
 * be acted on (right boot, seq newer than last processed). */
bool at_status_cmd_is_new(const AtStatusCommandRequest *req,
			  uint32_t boot_id, uint32_t last_cmd_seq);
/* Expiry: false when based_on_ms is set and is in the future
 * or older than AT_STATUS_CMD_MAX_AGE_MS at now_ms (plugin
 * tick). based_on_ms == 0 (old sender) never expires. */
bool at_status_cmd_is_fresh(const AtStatusCommandRequest *req,
			    uint32_t now_ms);

/* ---- names and UI formatting (integer math only) ---- */
/* Machine names used in the file format ("online", ...). */
const char *at_status_state_name(AtStatusState state);
const char *at_status_reason_name(AtStatusReason reason);
const char *at_status_cmd_name(AtStatusCommand cmd);
const char *at_status_cmd_result_name(AtStatusCommandResult result);
/* Human labels for the panel ("Online", "No phone", ...). */
const char *at_status_state_label(AtStatusState state);
/* Human explanation / next action for a reason; "" for NONE. */
const char *at_status_reason_label(AtStatusReason reason);

/* All formatters NUL-terminate when cap > 0, truncate safely,
 * and return the length written (excluding NUL). */
uint32_t at_status_format_ip(uint32_t ip, char *buf, uint32_t cap);
uint32_t at_status_format_mac(const uint8_t mac[6], char *buf,
			      uint32_t cap);
/* "0 b/s", "850 b/s", "12.4 Kb/s", "12.4 Mb/s", "1.2 Gb/s"
 * (decimal units, matching how link rates are quoted). */
uint32_t at_status_format_rate_bps(uint32_t bps, char *buf,
				   uint32_t cap);
/* "0 B", "850 B", "12.4 KB", "123 MB", "1.5 GB" (decimal). */
uint32_t at_status_format_bytes(uint64_t bytes, char *buf,
				uint32_t cap);
/* "45s", "12m 05s", "1h 23m", "2d 3h". */
uint32_t at_status_format_duration_s(uint32_t seconds, char *buf,
				     uint32_t cap);
/* "--" when unknown, else "3 ms". */
uint32_t at_status_format_ping_ms(int32_t ms, char *buf, uint32_t cap);
/* One line for the Guide row, e.g.
 * "Online - 12.4 Mb/s down, 1.2 Mb/s up",
 * "Phone connected - tethering off",
 * "Connecting - getting IP address...",
 * "Error - DHCP failed, toggle tethering". */
uint32_t at_status_format_guide_line(const AtStatusSnapshot *snap,
				     char *buf, uint32_t cap);

#endif
