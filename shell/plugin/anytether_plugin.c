// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 v2 resident DashLaunch plugin: Samsung Android USB
// Ethernet tethering (RNDIS) for the PeerSlop Xbox 360 (kernel 17559).
//
// Infrastructure adapted from AnyWiFi360 v85 (Omar's own GPL project):
// the Usbd DPC call ring (never call Usbd from the plugin thread),
// synchronous add/remove on Usbd's DPC with an endpoint close chain,
// stage/log/heartbeat files, disable flag, boot guard, boot-plugged
// rescan. The MT7601/WPA/scan layer is gone: the phone is the network
// (DHCP server + NAT gateway), this plugin speaks RNDIS + DHCP/ARP/ICMP.
//
// USB callbacks run on Usbd's DPC: they record flags/data only, never
// log or do file I/O. The plugin thread does everything else.
//
// v1 phone link PROVEN on Omar's console (04E8:6864 RNDIS, DHCP
// 10.177.121.108 gw 10.177.121.180, ping 4/4; interrupt endpoint
// open fails 0xC0051010, polling fallback proven). v2 adds staged
// netstack forwarding (default OFF): host-verified + xsdk-built,
// console-unverified. Stage C forwarding is NOT proven.
// v5 (2026-12-22): v4 Stage C activated, forwarded 30 frames and
// auto-reverted, but Ethernet/FTP never recovered until manual
// reboot and users stayed 0. Fixes: never eat an Xmit frame we
// cannot complete (unknown sender -> original carries it), real
// revert teardown (unclaim XAM UsbEnet bit, flush TX slots),
// GetLinkState mask queries merge instead of masking Ethernet,
// and title-range CNicUser validation (hw user at 0x3A0C6B88 was
// rejected by the kernel-only pointer gate in every version).
// v7 (host-only max-effort, hardware off): boot/bridge flow first
// (NetUsb360 proven model: XNet DHCPs over USB, no NAT) — title
// DHCP discover forwarded to phone when no LAN identity, phone
// DHCP reply delivered by chaddr, ARP bridge, identity persistence
// across boots, assumed gw/dns seeding, MSS clamp, fragment +
// generic-proto NAT, ICMP-error reverse NAT, bigger sample ring,
// plain-English stage, revert extension on real NAT/DHCP traffic.
// v6: v5 force-revert PASS (users=1, FTP alive) but real Ethernet-
// pull Aurora no-internet: title kept router-subnet identity while
// phone NAT routes only its DHCP subnet. v6 adds in-plugin IPv4 NAT
// (title IP preserved, LAN frames never to phone, DNS redirect,
// ARP proxy + identity-preserving DHCP answer when wired-down),
// frame-class diagnostics, bigger priority TX queue, wired link
// transition detection (pull -> link cycle + NAT; replug -> teardown
// so Ethernet/FTP recover), plugin lease renew/ARP unparked (NAT
// identity is the plugin lease), stricter verified definition.

#include <stdbool.h>
#include <stdint.h>
#include "plugin_shim.h"
#include "../../plugin/src/rndis.h"
#include "../../plugin/src/eth.h"
#include "../../plugin/src/translate.h"
#include "../../plugin/src/netstack_core.h"
#include "../../plugin/src/nat.h"

#define AT_VERSION "AnyTether360 v7.3"

static uint32_t g_ms;

/* Stage file: change-only + 5 s throttle (AnyWiFi v22 freeze fix),
 * force bypasses throttle for CONNECTED/failure stages. */
static void breadcrumb_ex(const char *stage, bool force)
{
	/* Also called from the netstack installer thread; bounded
	 * lock protects the statics, dropping a breadcrumb beats a
	 * hang (AnyWiFi360 v53). */
	static volatile uint32_t bc_lock;
	uint32_t spin = 0;
	while (__sync_lock_test_and_set(&bc_lock, 1u)) {
		if (++spin > 100000u)
			return;
	}
	static char last[128];
	static uint32_t last_ms;
	bool skip = (!force && !strcmp(last, stage)) ||
		(!force && last_ms && g_ms - last_ms < 5000);
	if (!skip) {
		aw_snprintf(last, sizeof last, "%s", stage);
		last_ms = g_ms;
		char buf[192];
		aw_snprintf(buf, sizeof buf, "%s tick_ms=%u %s\n",
			    AT_VERSION, (unsigned)g_ms, stage);
		aw_write_file("anytether_stage.txt", buf, strlen(buf));
		aw_plugin_log("stage: %s", stage);
	}
	__sync_lock_release(&bc_lock);
}
static void breadcrumb(const char *stage) { breadcrumb_ex(stage, false); }

static bool plugin_disabled(void)
{
	static uint32_t last_check;
	static bool cached;
	static bool first = true;
	if (first || g_ms - last_check >= 5000) {
		first = false;
		last_check = g_ms;
		cached = aw_file_exists("anytether_disable.txt");
	}
	return cached;
}

static void sleep_ms(uint32_t ms)
{
	if (ms < 2)
		ms = 2;
	int64_t interval = -(int64_t)ms * 10000;
	g_ms += ms;
	KeDelayExecutionThread(0, 0, &interval);
}

/* Netstack forwarding v2 (docs/netstack-plan.md): staged detours
 * ported from AnyWiFi360, default OFF. Flag file absent = none of
 * it runs and v1 behaviour is intact. Block is after pump(). */
static volatile bool g_netstack_enabled;
static volatile bool g_link_active;
static volatile bool g_netstack_installed;
static volatile bool g_netstack_active; /* stage C, after link gate */
static volatile uint32_t g_ns_stage; /* 0 off, 1 A, 2 B, 3 C */
static volatile bool g_ns_link_ready; /* DHCP+gw MAC+ping gate */
static volatile bool g_ns_boot_disabled; /* Gate1 strike/safe mode */
static volatile bool g_ns_safe_mode;
static volatile uint32_t ns_rx_seen, ns_tx_seen;
static void netstack_boot_guard(void);
static uint32_t netstack_read_stage(void);
static void netstack_stagea_install(void);
static void netstack_poll(void);
static void netstack_tx_drain(void);
static void netstack_rx_deliver(const uint8_t *eth, uint32_t len);
static void netstack_park_if_installed(void);
static void netstack_on_session_end(void);
static void netstack_log_status(const char *why);
static void netstack_activate_after_dhcp(void);
static void ns_log_samples(void);
static void ns_nat_sync(void);
static uint32_t ns_deliver_to_users(const uint8_t *eth, uint32_t len);
static void ns_counters_str(char *buf, uint32_t cap);

enum {
	VID_SAMSUNG = 0x04E8,
	CONFIG_BUFFER_BYTES = 2048
};

enum {
	ORD_ADD_DEVICE_COMPLETE = 740,
	ORD_CANCEL_ASYNC_TRANSFER = 741,
	ORD_GET_DEVICE_SPEED = 742,
	ORD_GET_ENDPOINT_DESCRIPTOR = 744,
	ORD_OPEN_DEFAULT_ENDPOINT = 746,
	ORD_OPEN_ENDPOINT = 747,
	ORD_QUEUE_ASYNC_TRANSFER = 748,
	ORD_QUEUE_CLOSE_DEFAULT_ENDPOINT = 749,
	ORD_QUEUE_CLOSE_ENDPOINT = 750,
	ORD_REMOVE_DEVICE_COMPLETE = 751,
	ORD_REGISTER_DRIVER_OBJECT = 755,
	ORD_UNREGISTER_DRIVER_OBJECT = 756,
	ORD_RESET_DEVICE = 758,
	ORD_GET_DEVICE_DESCRIPTOR = 759,
	ORD_RESCAN_UNRECOGNIZED = 890,
};

typedef struct {
	uint32_t endpoint;
	uint32_t callback;
	uint32_t saved_endpoint;
	uint8_t padding[4];
	uint8_t flags;
	uint8_t controller_index;
	uint8_t pad2;
	uint8_t endpoint_index;
	void *buffer;
	uint32_t length;
} UsbTrb;

typedef struct {
	uint8_t bm_request_type;
	uint8_t b_request;
	uint16_t w_value; /* little-endian on the wire */
	uint16_t w_index;
	uint16_t w_length;
} UsbSetupPacket;

typedef struct {
	UsbTrb trb;
	uint8_t pad[4];
	UsbSetupPacket packet;
} UsbControlTrb;
_Static_assert(__builtin_offsetof(UsbTrb, endpoint) == 0, "trb endpoint");
_Static_assert(__builtin_offsetof(UsbTrb, callback) == 4, "trb callback");
_Static_assert(__builtin_offsetof(UsbTrb, saved_endpoint) == 8, "trb saved");
_Static_assert(__builtin_offsetof(UsbTrb, flags) == 16, "trb flags");
_Static_assert(__builtin_offsetof(UsbTrb, buffer) == 20, "trb buffer");
_Static_assert(__builtin_offsetof(UsbTrb, length) == 24, "trb length");

typedef void (*TransferCallback)(UsbTrb *trb, uint32_t status);

typedef struct DriverObject {
	struct DriverObject *next;
	struct DriverObject *prev;
	uint32_t reserved_08;
	void *add_device;
	void *remove_device;
	void *select_device;
	void *optional_callback;
} DriverObject;
_Static_assert(sizeof(DriverObject) == 0x1C, "driver object layout");
_Static_assert(__builtin_offsetof(DriverObject, add_device) == 0x0C, "add");
_Static_assert(__builtin_offsetof(DriverObject, remove_device) == 0x10, "rm");
_Static_assert(__builtin_offsetof(DriverObject, select_device) == 0x14, "sel");

static void *fn_add_complete;
static void *fn_cancel;
static void *fn_get_speed;
static void *fn_open_default;
static void *fn_queue;
static void *fn_close_default;
static void *fn_remove_complete;
static void *fn_register;
static void *fn_unregister;
static void *fn_get_descriptor;
static void *fn_get_endpoint;

static DriverObject driver_object;
static volatile uint32_t device_handle;
static volatile bool device_present;
static volatile bool removing;
static volatile uint32_t open_status;
static volatile uint32_t select_count, add_count, remove_count;
static volatile uint32_t seen_vid, seen_pid, seen_class;
static volatile uint32_t candidate_type, candidate_class;
static uint8_t device_descriptor_copy[18];
static uint8_t config_buffer[CONFIG_BUFFER_BYTES] __attribute__((aligned(4096)));
static UsbControlTrb control_trb;
static volatile bool config_done;
static volatile uint32_t config_stage, config_status, config_length;
static volatile uint32_t config_total, config_value;

/* One plug-record line per plug (AnyWiFi v68 lesson). */
static uint32_t plug_recorded_gen;
static char plug_layout[96] = "none";
static uint32_t plug_speed;
static void plug_record(const char *outcome); /* after device_gen */

/* ---- v27 plug-freeze fix: Usbd call ring on Usbd's DPC ----
 * Evidence: xcn docs/INTERNALS.md - "Usbd takes no locks.
 * UsbdQueueAsyncTransfer edits an unlocked qTD free list, and the
 * kernel's own drivers only call Usbd from its DPC and timers. The
 * driver thread therefore never calls Usbd: it posts requests to a
 * ring that a DPC on Usbd's processor executes."
 * The title got away with calling Usbd from its thread (nothing else
 * used USB); the resident plugin runs beside Aurora, whose storage/
 * HID traffic races those unlocked lists on another hardware thread.
 * So: add/remove/select and transfer completions (already on Usbd's
 * DPC) call Usbd directly, synchronously, exactly as
 * xbox360-bluetooth and xcn do. Every Usbd call from the plugin
 * thread is posted to this ring and executed by our DPC targeted at
 * Usbd's processor (byte 3 of Usbd's own timer DPC at 0x801721D0,
 * kernel 17559; xcn xa_plugin.c). Queue/cancel/close are async
 * (completion callback semantics unchanged); open/speed/register/
 * unregister are sync with a bounded wait and an abandon path.
 * Stale entries (adapter removed/replugged since posting, generation
 * mismatch) never touch the kernel node: queue/close entries get a
 * cancelled completion (0xC0000120) instead, as xcn fail_xfer does.
 * If the DPC API or the 17559 layout check fails, dpc_ready stays
 * false and calls run direct (title behaviour), logged once. */
#define AW_BARRIER() __asm__ volatile("lwsync" ::: "memory")
typedef struct {
	uint16_t type;
	uint8_t inserted;
	uint8_t target_processor; /* processor + 1, 0 = current */
	void *flink, *blink;
	void (*routine)(void *dpc, void *context, void *arg1, void *arg2);
	void *context, *arg1, *arg2;
} AwKdpc;
enum {
	AW_OP_QUEUE = 1, AW_OP_CANCEL, AW_OP_CLOSE_EP, AW_OP_CLOSE_DEFAULT,
	AW_OP_OPEN_EP, AW_OP_GET_SPEED, AW_OP_REGISTER, AW_OP_UNREGISTER,
	AW_OP_OPEN_DEFAULT, /* v44 fw ladder default-ep reopen */
	AW_OP_RESCAN, AW_OP_RESET,
	AW_CALL_POSTED = 1, AW_CALL_RUNNING = 2, AW_CALL_ABANDONED = 3,
	AW_CALL_RING = 32 /* power of two */
};
typedef struct {
	uint32_t op;
	uint32_t handle;
	uint32_t gen;
	UsbTrb *trb;       /* queue/cancel/close; register/rescan: arg ptr */
	uint32_t *ep_out;  /* open endpoint result slot */
	uint32_t a, b;     /* open: endpoint address, (unused) */
	volatile uint32_t state;
	volatile uint32_t done;
	volatile uint32_t result;
} AwCall;
static AwCall aw_calls[AW_CALL_RING];
static volatile uint32_t aw_call_head, aw_call_tail;
static AwKdpc aw_call_dpc;
static void *fn_open_endpoint;
static void *fn_close_endpoint;
static void *fn_ke_initialize_dpc;
static void *fn_ke_insert_queue_dpc;
static void *fn_rescan_unrecognized;
static void *fn_reset_device;
static volatile bool aw_dpc_ready;
static volatile uint32_t aw_abandon_count; /* per-call, never permanent */
static volatile uint32_t aw_close_step, aw_close_count, aw_removing_since_ms;
static volatile uint32_t device_gen; /* bumped on every add (DPC) */
/* (AnyWiFi session debounce state not needed: RNDIS sessions park until remove.) */
/* Open bulk endpoint handles, tracked so remove can close them all.
 * Written by the plugin thread (open/close), read+cleared by the
 * remove callback on Usbd's DPC; single words, no lock needed. */
#define AW_EP_MAX 8
static volatile uint32_t aw_ep_registry[AW_EP_MAX];
static void aw_ep_track(uint32_t endpoint)
{
	if (!endpoint) return;
	for (int i = 0; i < AW_EP_MAX; i++)
		if (aw_ep_registry[i] == endpoint) return;
	for (int i = 0; i < AW_EP_MAX; i++)
		if (!aw_ep_registry[i]) { aw_ep_registry[i] = endpoint; return; }
}
static void __attribute__((unused)) aw_ep_untrack(uint32_t endpoint)
{
	for (int i = 0; i < AW_EP_MAX; i++)
		if (aw_ep_registry[i] == endpoint) aw_ep_registry[i] = 0;
}
static void rescan_init(HANDLE kernel);
static void rescan_poll(void);
static bool aw_call_stale(const AwCall *c)
{
	switch (c->op) {
	case AW_OP_QUEUE: case AW_OP_CANCEL: case AW_OP_CLOSE_EP:
	case AW_OP_CLOSE_DEFAULT: case AW_OP_OPEN_EP: case AW_OP_GET_SPEED:
	case AW_OP_OPEN_DEFAULT: case AW_OP_RESET:
		return c->gen != device_gen || c->handle != device_handle ||
			removing || !device_present;
	default:
		return false;
	}
}
static void aw_call_execute(AwCall *c)
{
	if (aw_call_stale(c)) {
		if (c->op == AW_OP_QUEUE || c->op == AW_OP_CLOSE_EP ||
		    c->op == AW_OP_CLOSE_DEFAULT) {
			/* Cancelled completion, as Usbd itself would deliver. */
			if (c->trb && c->trb->callback)
				((TransferCallback)(uintptr_t)c->trb->callback)(
					c->trb, (int32_t)0xC0000120u);
		}
		c->result = 0xC0000001u;
		AW_BARRIER();
		c->done = 1;
		return;
	}
	switch (c->op) {
	case AW_OP_QUEUE: {
		typedef void (*QueueFn)(uint32_t, UsbTrb *);
		((QueueFn)fn_queue)(c->handle, c->trb);
		break;
	}
	case AW_OP_CANCEL: {
		typedef void (*CancelFn)(uint32_t, UsbTrb *);
		if (fn_cancel) ((CancelFn)fn_cancel)(c->handle, c->trb);
		break;
	}
	case AW_OP_CLOSE_EP: {
		typedef void (*CloseEpFn)(uint32_t, uint32_t *);
		if (fn_close_endpoint)
			((CloseEpFn)fn_close_endpoint)(c->handle, &c->trb->endpoint);
		break;
	}
	case AW_OP_CLOSE_DEFAULT: {
		typedef void (*CloseDefault)(uint32_t, uint32_t *);
		((CloseDefault)fn_close_default)(c->handle, &c->trb->endpoint);
		break;
	}
	case AW_OP_OPEN_EP: {
		typedef uint32_t (*OpenEp)(uint32_t, int32_t, uint8_t, uint16_t,
			uint8_t, uint32_t *);
		/* b packs transfer type (low byte) + maxpacket (>>8):
		 * bulk=2, interrupt=3 (USB transfer types). */
		c->result = ((OpenEp)fn_open_endpoint)(c->handle,
			(int32_t)(c->b & 0xFFu), (uint8_t)c->a,
			(uint16_t)(c->b >> 8), 0, c->ep_out);
		break;
	}
	case AW_OP_OPEN_DEFAULT: {
		typedef int32_t (*OpenDefault)(uint32_t, uint32_t *);
		c->result = (uint32_t)((OpenDefault)fn_open_default)(c->handle, c->ep_out);
		break;
	}
	case AW_OP_GET_SPEED: {
		typedef uint32_t (*GetSpeed)(uint32_t);
		c->result = ((GetSpeed)fn_get_speed)(c->handle);
		break;
	}
	case AW_OP_REGISTER: {
		typedef void (*Register)(DriverObject *);
		((Register)fn_register)((DriverObject *)c->trb);
		break;
	}
	case AW_OP_UNREGISTER: {
		typedef void (*Unregister)(DriverObject *);
		((Unregister)fn_unregister)((DriverObject *)c->trb);
		break;
	}
	case AW_OP_RESET: {
		typedef void (*ResetFn)(uint32_t, uint32_t);
		if (fn_reset_device) ((ResetFn)fn_reset_device)(c->handle, 1);
		break;
	}
	case AW_OP_RESCAN: {
		typedef void (*Rescan)(void *);
		if (fn_rescan_unrecognized)
			((Rescan)fn_rescan_unrecognized)(c->trb);
		break;
	}
	}
	AW_BARRIER();
	c->done = 1;
}
/* Runs only on Usbd's DPC: from aw_call_dpc and from transfer
 * completions (config/asic/rx), which are already there. The busy
 * gate keeps completion-chained drains from recursing. */
static volatile uint32_t aw_drain_busy;
static void aw_usbd_drain(void)
{
	if (aw_drain_busy) return;
	aw_drain_busy = 1;
	for (;;) {
		AW_BARRIER();
		while (aw_call_tail != aw_call_head) {
			AwCall *c = &aw_calls[aw_call_tail % AW_CALL_RING];
			if (__sync_bool_compare_and_swap(&c->state, AW_CALL_POSTED,
					AW_CALL_RUNNING))
				aw_call_execute(c);
			/* ABANDONED entries are skipped: the thread already
			 * ran that one call direct after its wait timed out. */
			AW_BARRIER();
			aw_call_tail++;
		}
		AW_BARRIER();
		aw_drain_busy = 0;
		AW_BARRIER();
		/* Re-check: an entry posted while we drained (its DPC
		 * insert may have coalesced with ours) must not strand. */
		if (aw_call_tail == aw_call_head)
			return;
		if (aw_drain_busy)
			return; /* another drainer took it */
		aw_drain_busy = 1;
	}
}
static void aw_call_dpc_routine(void *dpc, void *context, void *arg1, void *arg2)
{
	(void)dpc; (void)context; (void)arg1; (void)arg2;
	aw_usbd_drain();
}
static AwCall *aw_call_post(uint32_t op, uint32_t handle, UsbTrb *trb,
	uint32_t *ep_out, uint32_t a, uint32_t b)
{
	while (aw_call_head - aw_call_tail >= AW_CALL_RING) {
		int64_t d = -10000LL; /* 1 ms */
		KeDelayExecutionThread(0, 0, &d);
	}
	AwCall *c = &aw_calls[aw_call_head % AW_CALL_RING];
	c->op = op;
	c->handle = handle;
	c->gen = device_gen;
	c->trb = trb;
	c->ep_out = ep_out;
	c->a = a;
	c->b = b;
	c->result = 0;
	c->done = 0;
	AW_BARRIER();
	c->state = AW_CALL_POSTED;
	AW_BARRIER();
	aw_call_head++;
	AW_BARRIER();
	typedef uint32_t (*InsertDpc)(AwKdpc *, void *, void *);
	((InsertDpc)fn_ke_insert_queue_dpc)(&aw_call_dpc, 0, 0);
	return c;
}
static uint32_t aw_usbd_post_sync_b(uint32_t op, uint32_t handle, UsbTrb *trb,
	uint32_t *ep_out, uint32_t a, uint32_t b)
{
	if (!aw_dpc_ready) {
		AwCall c;
		memset(&c, 0, sizeof c);
		c.op = op; c.handle = handle; c.gen = device_gen; c.trb = trb;
		c.ep_out = ep_out; c.a = a; c.b = b;
		aw_call_execute(&c);
		return c.result;
	}
	AwCall *c = aw_call_post(op, handle, trb, ep_out, a, b);
	/* Bounded wait: DPCs preempt threads, so this is normally
	 * microseconds. 100 us slices, 2 s total, then abandon. */
	for (uint32_t i = 0; i < 20000 && !c->done; i++) {
		int64_t d = -1000LL; /* 100 us */
		KeDelayExecutionThread(0, 0, &d);
	}
	if (!c->done &&
	    __sync_bool_compare_and_swap(&c->state, AW_CALL_POSTED,
			AW_CALL_ABANDONED)) {
		aw_abandon_count++;
		aw_plugin_log("usbd: DPC call op %u never ran (abandon %u), this call direct only", (unsigned)op, (unsigned)aw_abandon_count);
		AwCall direct = *c;
		aw_call_execute(&direct);
		return direct.result;
	}
	while (!c->done) { /* RUNNING: it will finish */
		int64_t d = -1000LL;
		KeDelayExecutionThread(0, 0, &d);
	}
	return c->result;
}
/* Sync submission: returns once the DPC executed the Usbd call;
 * transfer/close completion still arrives via the TRB callback. */
static uint32_t aw_usbd_post_sync(uint32_t op, uint32_t handle, UsbTrb *trb,
	uint32_t *ep_out, uint32_t a)
{ return aw_usbd_post_sync_b(op, handle, trb, ep_out, a, 0); }
static void aw_usbd_queue(uint32_t handle, UsbTrb *trb)
{ aw_usbd_post_sync(AW_OP_QUEUE, handle, trb, 0, 0); }
static void aw_usbd_cancel(uint32_t handle, UsbTrb *trb)
{ aw_usbd_post_sync(AW_OP_CANCEL, handle, trb, 0, 0); }
static void __attribute__((unused)) aw_usbd_close_ep(uint32_t handle, UsbTrb *trb)
{ aw_usbd_post_sync(AW_OP_CLOSE_EP, handle, trb, 0, 0); }
static uint32_t aw_usbd_open_ep(uint32_t handle, uint8_t addr, uint8_t type,
	uint16_t maxpacket, uint32_t *ep_out)
{ return aw_usbd_post_sync_b(AW_OP_OPEN_EP, handle, 0, ep_out, addr,
		(uint32_t)type | ((uint32_t)maxpacket << 8)); }
static void __attribute__((unused)) aw_usbd_close_default(uint32_t handle, UsbTrb *trb)
{ aw_usbd_post_sync(AW_OP_CLOSE_DEFAULT, handle, trb, 0, 0); }
static uint32_t __attribute__((unused)) aw_usbd_open_default(uint32_t handle, uint32_t *ep_out)
{ return aw_usbd_post_sync(AW_OP_OPEN_DEFAULT, handle, 0, ep_out, 0); }
static uint32_t aw_usbd_get_speed(uint32_t handle)
{ return aw_usbd_post_sync(AW_OP_GET_SPEED, handle, 0, 0, 0); }
static void aw_usbd_register(DriverObject *object)
{ aw_usbd_post_sync(AW_OP_REGISTER, 0, (UsbTrb *)object, 0, 0); }
static void aw_usbd_unregister(DriverObject *object)
{ aw_usbd_post_sync(AW_OP_UNREGISTER, 0, (UsbTrb *)object, 0, 0); }
static void __attribute__((unused)) aw_usbd_reset(uint32_t handle)
{ aw_usbd_post_sync(AW_OP_RESET, handle, 0, 0, 0); }
static void aw_usbd_rescan(void *ctx)
{ aw_usbd_post_sync(AW_OP_RESCAN, 0, (UsbTrb *)ctx, 0, 0); }
/* Resolve + arm the DPC. Layout guards are xcn's 17559 checks:
 * Usbd timer DPC type word 0x0013 at 0x801721D0, byte 3 = target
 * processor + 1. Any mismatch: direct calls, no DPC.
 * v27: queue/cancel/close/rescan are SYNC submissions too - the
 * thread waits until the DPC has executed the Usbd call (not the
 * transfer completion). Async posting let the thread reuse/free
 * TRB state and race remove/add against still-queued ring entries
 * (v26 console: remove mid-scan, bogus add, replug freeze). */
static void aw_usbd_dpc_init(HANDLE kernel)
{
	void *init = 0, *insert = 0;
	XexGetProcedureAddress(kernel, 111, &init);   /* KeInitializeDpc */
	XexGetProcedureAddress(kernel, 123, &insert); /* KeInsertQueueDpc */
	fn_ke_initialize_dpc = init;
	fn_ke_insert_queue_dpc = insert;
	if (!init || !insert || XboxKrnlVersion->build != 17559 ||
	    *(volatile uint16_t *)(uintptr_t)0x801721D0u != 0x0013) {
		aw_plugin_log("usbd: DPC unavailable (init %p insert %p), direct Usbd calls", init, insert);
		return;
	}
	memset(&aw_call_dpc, 0, sizeof aw_call_dpc);
	typedef void (*InitDpc)(AwKdpc *, void *, void *);
	((InitDpc)init)(&aw_call_dpc, (void *)aw_call_dpc_routine, 0);
	aw_call_dpc.target_processor =
		*(volatile uint8_t *)(uintptr_t)(0x801721D0u + 3);
	aw_dpc_ready = true;
	aw_plugin_log("usbd: call ring DPC armed, target processor %u",
		(unsigned)aw_call_dpc.target_processor);
}
static uint16_t le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t __attribute__((unused)) le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Setup-packet 16-bit fields are little-endian on the wire; the PPC is
// big-endian, so store them byte-swapped.
static uint16_t wire16(uint16_t value)
{
	return (uint16_t)((value >> 8) | (value << 8));
}

static void plug_record(const char *outcome)
{
	if (plug_recorded_gen == device_gen && device_gen)
		return;
	plug_recorded_gen = device_gen;
	aw_plugin_log("plug-record: build=v5 gen=%u vid=%04X pid=%04X class=%02X/%02X/%02X speed=%u layout=%s outcome=%s",
		      (unsigned)device_gen, (unsigned)seen_vid,
		      (unsigned)seen_pid, (unsigned)(seen_class >> 16),
		      (unsigned)((seen_class >> 8) & 0xFF),
		      (unsigned)(seen_class & 0xFF), (unsigned)plug_speed,
		      plug_layout, outcome);
}

static void ip_str(uint32_t ip, char out[16])
{
	aw_snprintf(out, 16, "%u.%u.%u.%u", (unsigned)(ip >> 24),
		    (unsigned)((ip >> 16) & 0xFF),
		    (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
}

/* ---- select / add / remove (Usbd DPC: no logging, no file I/O) ---- */
/* Claim policy: the select callback only gets the device descriptor
 * (plus a candidate descriptor whose exact meaning is unverified on
 * PeerSlop), so interface-class matching happens after add, from the
 * config descriptor. Claim Samsung VID (any PID: tethering toggles
 * re-enumerate with a new PID), device-level RNDIS classes, or a
 * candidate that is an RNDIS interface descriptor. Everything else is
 * refused so HID/storage/AnyLink keep their devices. If the claimed
 * phone has no RNDIS interfaces (tethering off), the session parks
 * with a stage telling Omar to enable USB tethering; toggling it
 * re-enumerates the phone and we get a fresh add. */
static uint32_t select_device(const uint8_t *candidate,
			      const uint8_t *descriptor, DriverObject *object)
{
	(void)object;
	if (!descriptor || descriptor[0] < 18 || descriptor[1] != 1)
		return 0;
	const uint16_t vid = le16(descriptor + 8);
	const uint16_t pid = le16(descriptor + 10);
	seen_vid = vid;
	seen_pid = pid;
	seen_class = ((uint32_t)descriptor[4] << 16) |
		     ((uint32_t)descriptor[5] << 8) | descriptor[6];
	select_count++;
	candidate_type = 0;
	candidate_class = 0;
	bool candidate_rndis = false;
	if (candidate && MmIsAddressValid((void *)(uintptr_t)candidate) &&
	    candidate[0] >= 9 && candidate[1] == 4 /* INTERFACE */) {
		candidate_type = candidate[1];
		candidate_class = ((uint32_t)candidate[5] << 16) |
				  ((uint32_t)candidate[6] << 8) | candidate[7];
		candidate_rndis = rndis_is_control_class(candidate[5],
							candidate[6],
							candidate[7]);
	}
	if (device_present || removing)
		return 0; /* one phone at a time, none mid-removal */
	if (vid == VID_SAMSUNG || candidate_rndis)
		return 1;
	return rndis_is_control_class(descriptor[4], descriptor[5],
				      descriptor[6]);
}

static void queue_control_dpc(uint8_t type, uint8_t request, uint16_t value,
			      uint16_t index, void *buffer, uint32_t length,
			      int32_t (*done)(UsbTrb *, int32_t));

static int32_t config_transfer_done(UsbTrb *trb, int32_t status)
{
	config_status = (uint32_t)status;
	config_length = trb->length;
	if (status == 0 && !removing && config_stage == 0 &&
	    trb->length >= 9) {
		config_stage = 1;
		config_total = le16(config_buffer + 2);
		config_value = config_buffer[5] ? config_buffer[5] : 1;
		uint32_t want = config_total;
		if (want < 9)
			want = 9;
		if (want > CONFIG_BUFFER_BYTES)
			want = CONFIG_BUFFER_BYTES;
		queue_control_dpc(0x80, 6, (2 << 8) | 0, 0, config_buffer,
				  want, config_transfer_done);
		return 0;
	}
	if (status == 0 && !removing && config_stage == 1) {
		config_stage = 2;
		/* SET_CONFIGURATION with the descriptor's own value. */
		queue_control_dpc(0x00, 9, (uint16_t)config_value, 0, 0, 0,
				  config_transfer_done);
		return 0;
	}
	config_done = true;
	aw_usbd_drain();
	return 0;
}

static void queue_control_dpc(uint8_t type, uint8_t request, uint16_t value,
			      uint16_t index, void *buffer, uint32_t length,
			      int32_t (*done)(UsbTrb *, int32_t))
{
	const uint32_t endpoint = control_trb.trb.endpoint;
	const uint32_t saved = control_trb.trb.saved_endpoint;
	memset(&control_trb, 0, sizeof control_trb);
	control_trb.trb.endpoint = endpoint;
	control_trb.trb.saved_endpoint = saved;
	control_trb.trb.callback = (uint32_t)(uintptr_t)done;
	control_trb.trb.flags = 1;
	control_trb.trb.buffer = length ? buffer : 0;
	control_trb.trb.length = length;
	control_trb.packet.bm_request_type = type;
	control_trb.packet.b_request = request;
	control_trb.packet.w_value = wire16(value);
	control_trb.packet.w_index = wire16(index);
	control_trb.packet.w_length = wire16((uint16_t)length);
	typedef void (*Queue)(uint32_t, UsbTrb *);
	((Queue)fn_queue)(device_handle, &control_trb.trb);
}

/* Add callback (Usbd DPC): AddComplete first, then open default
 * endpoint, then queue config-descriptor fetch -- proven AnyWiFi order. */
static void add_device(uint32_t handle)
{
	typedef int32_t (*AddComplete)(uint32_t, int32_t);
	if (device_present || removing || !handle) {
		((AddComplete)fn_add_complete)(handle, (int32_t)0xC0000001u);
		return;
	}
	device_gen++;
	for (int i = 0; i < AW_EP_MAX; i++)
		aw_ep_registry[i] = 0;
	device_handle = handle;
	device_present = true;
	add_count++;
	typedef const uint8_t *(*GetDescriptor)(uint32_t);
	const uint8_t *descriptor = ((GetDescriptor)fn_get_descriptor)(handle);
	if (descriptor)
		memcpy(device_descriptor_copy, descriptor,
		       sizeof device_descriptor_copy);
	((AddComplete)fn_add_complete)(handle, 0);
	memset(&control_trb, 0, sizeof control_trb);
	typedef int32_t (*OpenDefault)(uint32_t, uint32_t *);
	open_status = (uint32_t)((OpenDefault)fn_open_default)(
		handle, &control_trb.trb.endpoint);
	if ((int32_t)open_status < 0) {
		config_done = true;
		config_status = open_status;
		return;
	}
	control_trb.trb.saved_endpoint = control_trb.trb.endpoint;
	config_done = false;
	config_stage = 0;
	config_status = 0;
	config_total = 0;
	config_value = 1;
	queue_control_dpc(0x80, 6, (2 << 8) | 0, 0, config_buffer, 9,
			  config_transfer_done);
}

static uint32_t close_eps[AW_EP_MAX + 1];
static uint32_t close_ep_count, close_ep_step, close_handle;
static UsbTrb close_trbs[AW_EP_MAX + 1];
static int32_t close_done(UsbTrb *trb, int32_t status);
static void close_next(void)
{
	if (close_ep_step < close_ep_count) {
		uint32_t step = close_ep_step++;
		aw_close_step = step + 1;
		aw_close_count = close_ep_count;
		UsbTrb *c = &close_trbs[step];
		memset(c, 0, sizeof *c);
		c->callback = (uint32_t)(uintptr_t)close_done;
		c->saved_endpoint = close_eps[step];
		if (step + 1 == close_ep_count) {
			typedef void (*CloseDefault)(uint32_t, uint32_t *);
			((CloseDefault)fn_close_default)(close_handle,
							 &c->endpoint);
		} else {
			typedef void (*CloseEp)(uint32_t, uint32_t *);
			((CloseEp)fn_close_endpoint)(close_handle,
						     &c->endpoint);
		}
		return;
	}
	uint32_t handle = close_handle;
	close_handle = 0;
	aw_close_step = close_ep_count;
	aw_close_count = close_ep_count;
	removing = false;
	if (handle) {
		typedef int32_t (*RemoveComplete)(uint32_t);
		((RemoveComplete)fn_remove_complete)(handle);
	}
}
static int32_t close_done(UsbTrb *trb, int32_t status)
{
	(void)trb;
	(void)status;
	close_next();
	return 0;
}

static void remove_device(uint32_t handle)
{
	remove_count++;
	if (handle == device_handle && removing)
		return;
	if (handle != device_handle) {
		typedef int32_t (*RemoveComplete)(uint32_t);
		((RemoveComplete)fn_remove_complete)(handle);
		return;
	}
	removing = true;
	device_present = false;
	device_handle = 0;
	/* Close every open endpoint, default last, chain on this DPC,
	 * then RemoveDeviceComplete (AnyWiFi/xbox360-bluetooth pattern).
	 * No HALT here: the phone is already gone. */
	close_ep_count = 0;
	for (int i = 0; i < AW_EP_MAX; i++) {
		uint32_t ep = aw_ep_registry[i];
		aw_ep_registry[i] = 0;
		if (!ep)
			continue;
		bool dup = false;
		for (uint32_t j = 0; j < close_ep_count; j++)
			if (close_eps[j] == ep)
				dup = true;
		if (!dup)
			close_eps[close_ep_count++] = ep;
	}
	{
		uint32_t ep = control_trb.trb.endpoint;
		bool dup = !ep;
		for (uint32_t j = 0; j < close_ep_count; j++)
			if (close_eps[j] == ep)
				dup = true;
		if (!dup)
			close_eps[close_ep_count++] = ep;
	}
	aw_close_step = 0;
	aw_close_count = close_ep_count;
	aw_removing_since_ms = g_ms ? g_ms : 1;
	close_ep_step = 0;
	close_handle = handle;
	close_next();
}

/* ---- plugin-thread transfer helpers (all Usbd via the DPC ring) ---- */
static uint8_t ctrl_buf[RNDIS_CONTROL_BUFFER_BYTES + 64]
	__attribute__((aligned(4096)));
static uint8_t ctrl_resp[RNDIS_CONTROL_BUFFER_BYTES + 64]
	__attribute__((aligned(4096)));
static uint8_t rx_buf[16384] __attribute__((aligned(4096)));
static uint8_t tx_buf[2048] __attribute__((aligned(4096)));
static uint8_t int_buf[64] __attribute__((aligned(4096)));
static UsbTrb bulk_in_trb, bulk_out_trb, int_trb;
static volatile bool ctrl_done, bulk_in_done, bulk_out_done, int_done;
static volatile uint32_t ctrl_gen_tag, bulk_in_gen_tag, bulk_out_gen_tag, int_gen_tag, usb_stale_cb;
static volatile uint32_t ctrl_status, bulk_in_status, bulk_out_status;
static volatile uint32_t ctrl_length, bulk_in_length, int_status;
static volatile uint32_t int_length;
static bool ctrl_dead, tx_dead; /* wedged TRB: never reuse this session */
static uint32_t ep_bulk_in, ep_bulk_out, ep_interrupt;
static RndisLayout layout;
static uint8_t our_mac[6];
static uint32_t next_request_id = 1;

static int32_t ctrl_transfer_done(UsbTrb *trb, int32_t status)
{
	if (ctrl_gen_tag != device_gen) { usb_stale_cb++; return 0; }
	ctrl_status = (uint32_t)status;
	ctrl_length = trb->length;
	ctrl_done = true;
	aw_usbd_drain();
	return 0;
}
static int32_t bulk_in_done_cb(UsbTrb *trb, int32_t status)
{
	if (bulk_in_gen_tag != device_gen) { usb_stale_cb++; return 0; }
	bulk_in_status = (uint32_t)status;
	bulk_in_length = trb->length;
	bulk_in_done = true;
	aw_usbd_drain();
	return 0;
}
static int32_t bulk_out_done_cb(UsbTrb *trb, int32_t status)
{
	(void)trb;
	if (bulk_out_gen_tag != device_gen) { usb_stale_cb++; return 0; }
	bulk_out_status = (uint32_t)status;
	bulk_out_done = true;
	aw_usbd_drain();
	return 0;
}
static int32_t int_done_cb(UsbTrb *trb, int32_t status)
{
	if (int_gen_tag != device_gen) { usb_stale_cb++; return 0; }
	int_status = (uint32_t)status;
	int_length = trb->length;
	int_done = true;
	aw_usbd_drain();
	return 0;
}

static bool session_alive(uint32_t gen)
{
	return device_present && device_gen == gen && !plugin_disabled();
}

/* Wait for a completion flag; false on timeout/remove/disable. */
static bool wait_done(volatile bool *flag, uint32_t gen, uint32_t timeout_ms)
{
	uint32_t waited = 0;
	while (!*flag) {
		if (!session_alive(gen) || waited >= timeout_ms)
			return *flag;
		sleep_ms(2);
		waited += 2;
	}
	return true;
}

/* Synchronous control transfer from the plugin thread. On timeout:
 * cancel, wait briefly; if the cancel never completes the TRB is
 * wedged and never reused this session (AnyWiFi v41/v44 lesson). */
static bool control_xfer(uint32_t gen, uint8_t type, uint8_t request,
			 uint16_t value, uint16_t index, void *buffer,
			 uint32_t length, uint32_t timeout_ms,
			 uint32_t *status_out, uint32_t *length_out)
{
	if (ctrl_dead || !session_alive(gen))
		return false;
	const uint32_t endpoint = control_trb.trb.endpoint;
	const uint32_t saved = control_trb.trb.saved_endpoint;
	memset(&control_trb, 0, sizeof control_trb);
	control_trb.trb.endpoint = endpoint;
	control_trb.trb.saved_endpoint = saved;
	control_trb.trb.callback = (uint32_t)(uintptr_t)ctrl_transfer_done;
	control_trb.trb.flags = 1;
	control_trb.trb.buffer = length ? buffer : 0;
	control_trb.trb.length = length;
	control_trb.packet.bm_request_type = type;
	control_trb.packet.b_request = request;
	control_trb.packet.w_value = wire16(value);
	control_trb.packet.w_index = wire16(index);
	control_trb.packet.w_length = wire16((uint16_t)length);
	ctrl_done = false;
	ctrl_gen_tag = device_gen;
	aw_usbd_queue(device_handle, &control_trb.trb);
	if (!wait_done(&ctrl_done, gen, timeout_ms)) {
		if (session_alive(gen)) {
			aw_usbd_cancel(device_handle, &control_trb.trb);
			if (!wait_done(&ctrl_done, gen, 500)) {
				ctrl_dead = true;
				aw_plugin_log("usb: control TRB wedged (cancel never completed) - never reuse this session");
			}
		}
		if (status_out)
			*status_out = 0xC0000120u;
		return false;
	}
	if (status_out)
		*status_out = ctrl_status;
	if (length_out)
		*length_out = ctrl_length;
	return ctrl_status == 0;
}

static void queue_bulk_in(void)
{
	memset(&bulk_in_trb, 0, sizeof bulk_in_trb);
	bulk_in_trb.endpoint = ep_bulk_in;
	bulk_in_trb.saved_endpoint = ep_bulk_in;
	bulk_in_trb.callback = (uint32_t)(uintptr_t)bulk_in_done_cb;
	bulk_in_trb.flags = 1;
	bulk_in_trb.buffer = rx_buf;
	bulk_in_trb.length = sizeof rx_buf;
	bulk_in_done = false;
	bulk_in_gen_tag = device_gen;
	aw_usbd_queue(device_handle, &bulk_in_trb);
}

static void queue_interrupt(void)
{
	if (!ep_interrupt)
		return;
	memset(&int_trb, 0, sizeof int_trb);
	int_trb.endpoint = ep_interrupt;
	int_trb.saved_endpoint = ep_interrupt;
	int_trb.callback = (uint32_t)(uintptr_t)int_done_cb;
	int_trb.flags = 1;
	int_trb.buffer = int_buf;
	int_trb.length = sizeof int_buf;
	int_done = false;
	int_gen_tag = device_gen;
	aw_usbd_queue(device_handle, &int_trb);
}

/* tx_eth: the netstack seam's transmit side. Wraps one Ethernet frame
 * in a PACKET_MSG and sends it on bulk OUT. Synchronous, one at a
 * time; a wedged TX TRB is retired for the session, never reused. */
static uint32_t tx_gen;
static bool tx_eth(const uint8_t *eth, uint32_t len)
{
	if (tx_dead || !ep_bulk_out || !session_alive(tx_gen))
		return false;
	uint32_t n = rndis_wrap_packet(tx_buf, sizeof tx_buf, eth, len,
				       layout.bulk_out_maxpacket);
	if (!n) {
		aw_plugin_log("tx: frame %u too big to wrap", (unsigned)len);
		return false;
	}
	memset(&bulk_out_trb, 0, sizeof bulk_out_trb);
	bulk_out_trb.endpoint = ep_bulk_out;
	bulk_out_trb.saved_endpoint = ep_bulk_out;
	bulk_out_trb.callback = (uint32_t)(uintptr_t)bulk_out_done_cb;
	bulk_out_trb.flags = 1;
	bulk_out_trb.buffer = tx_buf;
	bulk_out_trb.length = n;
	bulk_out_done = false;
	bulk_out_gen_tag = device_gen;
	aw_usbd_queue(device_handle, &bulk_out_trb);
	if (!wait_done(&bulk_out_done, tx_gen, 2000)) {
		if (session_alive(tx_gen)) {
			aw_usbd_cancel(device_handle, &bulk_out_trb);
			if (!wait_done(&bulk_out_done, tx_gen, 500)) {
				tx_dead = true;
				aw_plugin_log("tx: bulk OUT TRB wedged - never reuse this session, replug phone");
				breadcrumb_ex("TX wedged - unplug phone, wait, plug again", true);
			}
		}
		return false;
	}
	if (bulk_out_status != 0) {
		aw_plugin_log("tx: bulk OUT status 0x%08X len %u",
			      (unsigned)bulk_out_status, (unsigned)n);
		return false;
	}
	ns_tx_seen++;
	return true;
}

/* rx_deliver: counts frames the plugin's own DHCP/ARP/ICMP did
 * not consume. Stage C delivery to XNet is netstack_rx_deliver,
 * called for every frame at the top of rx_dispatch while active. */
static void rx_deliver(const uint8_t *eth, uint32_t len)
{
	(void)eth;
	(void)len;
	ns_rx_seen++;
}

/* ---- session state ---- */
static uint32_t dhcp_xid;
static uint32_t ns_log_cap_arp, ns_log_cap_ping, ns_log_cap_reply;
static uint32_t ns_log_cap_dhcp, ns_log_caps_reset_ms;
static void ns_reset_log_caps(void)
{
	ns_log_cap_arp = ns_log_cap_ping = ns_log_cap_reply = 0;
	ns_log_cap_dhcp = 0;
	ns_log_caps_reset_ms = g_ms;
}
static uint8_t dhcp_state; /* 0 idle 1 discover 2 offer 3 request 4 ack */
static uint32_t conn_ip, dhcp_gateway, dhcp_server, dhcp_mask, dhcp_dns;
static uint32_t dhcp_lease_s, dhcp_renew_at_ms;
static uint8_t gw_mac[6];
static bool gw_mac_known;
static uint16_t ping_id = 0xA720;
static uint32_t ping_replies;
static uint32_t ping_last_ms; static bool ping_seen;
static uint32_t dhcp_ack_ms; static bool dhcp_ack_seen;
static volatile bool arp_reply_pending;
static uint8_t arp_reply_mac[6];
static uint32_t arp_reply_ip;
static uint32_t rx_frames, rx_bytes;
static uint32_t arp_req_seen;

static void rx_dispatch(const uint8_t *eth, uint32_t len)
{
	rx_frames++;
	rx_bytes += len;
	/* Stage C: XNet sees every frame (translated copy) in
	 * parallel with the plugin stack below. */
	if (g_netstack_enabled && g_ns_stage == 3)
		netstack_rx_deliver(eth, len);
	if (len < 14) {
		rx_deliver(eth, len);
		return;
	}
	uint16_t ethertype = (uint16_t)((eth[12] << 8) | eth[13]);
	if (ethertype == 0x0806) { /* ARP */
		EthArp a;
		if (eth_parse_arp(eth, len, &a)) {
			char s[16];
			ip_str(a.sender_ip, s);
			if (a.opcode == 2 && dhcp_gateway &&
			    a.sender_ip == dhcp_gateway &&
			    memcmp(eth + 6, a.sender_mac, 6) == 0) {
				memcpy(gw_mac, a.sender_mac, 6);
				gw_mac_known = true;
				if (ns_log_cap_arp++ < 8)
				aw_plugin_log("arp: reply %s is %02X:%02X:%02X:%02X:%02X:%02X",
					      s, a.sender_mac[0],
					      a.sender_mac[1], a.sender_mac[2],
					      a.sender_mac[3], a.sender_mac[4],
					      a.sender_mac[5]);
				return;
			}
			if (a.opcode == 1)
				arp_req_seen++;
			if (a.opcode == 1 && conn_ip &&
			    a.target_ip == conn_ip) {
				/* v6: plugin owns NAT lease identity, always
				 * answer ARP for conn_ip (v5 parked this for
				 * a lease handover that never happened). */
				memcpy(arp_reply_mac, a.sender_mac, 6);
				arp_reply_ip = a.sender_ip;
				arp_reply_pending = true;
				if (ns_log_cap_arp++ < 16) aw_plugin_log("arp: who-has us from %s, reply queued", s);
				return;
			}
		}
		rx_deliver(eth, len);
		return;
	}
	if (ethertype == 0x0800) {
		EthDhcpReply r;
		if (dhcp_state && dhcp_state < 4 &&
		    eth_parse_dhcp_reply(eth, len, our_mac, dhcp_xid, &r)) {
			char s1[16], s2[16];
			ip_str(r.yiaddr, s1);
			ip_str(r.gateway, s2);
			aw_plugin_log("dhcp: msg %u yiaddr %s gw %s lease %u",
				      (unsigned)r.msgtype, s1, s2,
				      (unsigned)r.lease_seconds);
			if (r.msgtype == 2 && dhcp_state == 1) {
				conn_ip = r.yiaddr;
				dhcp_server = r.server_ip;
				dhcp_gateway = r.gateway;
				dhcp_mask = r.mask;
				dhcp_dns = r.dns;
				dhcp_lease_s = r.lease_seconds;
				dhcp_state = 2;
			} else if (r.msgtype == 5 && dhcp_state == 3) {
				conn_ip = r.yiaddr;
				if (r.gateway && r.gateway != dhcp_gateway) {
					dhcp_gateway = r.gateway;
					gw_mac_known = false;
				}
				if (r.mask)
					dhcp_mask = r.mask;
				if (r.dns)
					dhcp_dns = r.dns;
				if (r.lease_seconds)
					dhcp_lease_s = r.lease_seconds;
				dhcp_state = 4;
				dhcp_ack_ms = g_ms; dhcp_ack_seen = true;
			} else if (r.msgtype == 6) {
				aw_plugin_log("dhcp: NAK, will re-DISCOVER (lease kept until new ACK)");
				dhcp_state = 0; /* conn_ip preserved v7.1 */
			}
			return;
		}
		uint32_t src = 0;
		if (eth_parse_icmp_echo_reply(eth, len, ping_id, 0xFFFF,
					      &src) &&
		    dhcp_gateway && src == dhcp_gateway) {
			ping_replies++;
			ping_last_ms = g_ms; ping_seen = true;
			char s[16];
			ip_str(src, s);
			if (ns_log_cap_ping++ < 16)
			aw_plugin_log("ping: reply %u from %s",
				      (unsigned)ping_replies, s);
			return;
		}
	}
	rx_deliver(eth, len);
}

/* Pump bulk IN + interrupt for up to ms milliseconds (or until the
 * session dies). Returns false if the session ended. */
static bool pump(uint32_t gen, uint32_t ms)
{
	uint32_t waited = 0;
	for (;;) {
		if (!session_alive(gen))
			return false;
		if (bulk_in_done) {
			if (bulk_in_status == 0 && bulk_in_length) {
				uint32_t off = 0;
				const uint8_t *eth;
				uint32_t elen, packets = 0;
				while (rndis_next_packet(rx_buf,
							 bulk_in_length,
							 &off, &eth, &elen)) {
					rx_dispatch(eth, elen);
					packets++;
				}
				if (!packets)
					aw_plugin_log("rx: bulk IN %u bytes, no valid PACKET_MSG (first type 0x%08X)",
						      (unsigned)bulk_in_length,
						      bulk_in_length >= 4 ?
						      (unsigned)rndis_get_le32(rx_buf) : 0);
			} else if (bulk_in_status != 0) {
				aw_plugin_log("rx: bulk IN status 0x%08X",
					      (unsigned)bulk_in_status);
			}
			if (session_alive(gen))
				queue_bulk_in();
		}
		if (ep_interrupt && int_done) {
			aw_plugin_log("int: notification status 0x%08X len %u req 0x%02X",
				      (unsigned)int_status,
				      (unsigned)int_length,
				      int_length >= 2 ? int_buf[1] : 0);
			if (session_alive(gen))
				queue_interrupt();
		}
		if (arp_reply_pending && conn_ip) {
			arp_reply_pending = false;
			uint8_t frame[64];
			uint32_t n = eth_build_arp_reply(frame, sizeof frame,
							 our_mac, conn_ip,
							 arp_reply_mac,
							 arp_reply_ip);
			if (n)
				tx_eth(frame, n);
		}
		if (g_netstack_enabled) {
			if (g_ns_stage == 2 || g_ns_stage == 3)
				netstack_tx_drain();
			netstack_poll();
		}
		if (waited >= ms)
			return true;
		sleep_ms(2);
		waited += 2;
	}
}

// ---- v2 netstack forwarding (docs/netstack-plan.md) ----
// Ported from AnyWiFi360 v85 netstack block (Omar's own GPL project;
// clean-room there from docs/netstack.md facts, no NetUsb360/CUsbEnet
// code). Stage A detours 10/10 and the 120 s force-revert are PROVEN
// on Omar's console in AnyWiFi360; Stage B mirror was partial
// (queued=0) and Stage C forwarding is NOT proven anywhere. This
// binary is console-unverified: default stage OFF (no flag file =
// no detours, exactly the AnyWiFi contract), detour done/blacklist
// state is v2-tagged so AnyWiFi's proven mask does not skip the
// one-by-one remap in this different binary.
// Adaptations from the Wi-Fi original: own MAC = RNDIS-queried
// our_mac (phone assigns it, never title-MAC adoption), SA/DA+ARP+
// DHCP translation via plugin/src/translate.c, link gate = DHCP
// lease + gateway MAC + ping reply (no WPA/keys), TX via tx_eth
// RNDIS bulk wrap, RX via rx_dispatch -> netstack_rx_deliver, no
// BSSID gateway fallback (phone answers ARP, proven v1), no legacy
// stage-0 activation (only stage C activates, after delayed
// detour install + link gate), verified forwarding = relevant
// inbound delivered AND later outbound XNet frame forwarded
// (outbound-initiated proof behind the phone NAT).
// Hooks never log, sleep, or do file I/O (they may run at DPC
// level); they only bump counters, queue copies, call completions.
// Every risky step is Gate1-marked + breadcrumbed before it runs.

#define NS_IFACE 8u
#define NS_MAX_USERS 8
#define NS_TX_SLOTS 64
#define NS_FRAME_MAX 1518u
#define NS_G_NIC_EMAC 0x801864B8u
#define NS_XAM_NIC_FLAGS 0x81A86C2Cu

enum {
	NS_H_SETUNICAST = 0, NS_H_ATTACH, NS_H_DETACH, NS_H_XMIT,
	NS_H_MCAST, NS_H_FLUSH, NS_H_GETLINK, NS_H_GETSTATS,
	NS_H_GETOPT, NS_H_SETOPT, NS_H_COUNT
};
static const uint32_t ns_ordinals[NS_H_COUNT] = {
	513, 514, 515, 516, 517, 518, 520, 521, 522, 523
};
static const char *const ns_names[NS_H_COUNT] = {
	"NicSetUnicastAddress", "NicAttach", "NicDetach", "NicXmit",
	"NicUpdateMcastMembership", "NicFlushXmitQueue", "NicGetLinkState",
	"NicGetStats", "NicGetOpt", "NicSetOpt"
};

typedef struct {
	uint32_t target;
	uint32_t trampoline[64]; /* v46: bl/bcl expansions */
	uint32_t original[4];
	bool installed;
	volatile uint32_t count;
	volatile uint32_t last_args[8];
	volatile uint32_t last_ret;
} NsHook;
static NsHook ns_hooks[NS_H_COUNT] __attribute__((aligned(32)));

typedef struct {
	uint32_t user;        /* CNicUser* or 0 if only attach info seen */
	uint32_t attach_info; /* NIC_ATTACH_INFO* */
	uint32_t flags;
	uint32_t mask;
	uint32_t ctx;
	uint32_t recv_cb;
	uint32_t xmit_complete_cb;
	uint32_t link_cb;
	uint32_t reg_ms; /* v7.2 eviction age */
} NsUser;
static NsUser ns_users[NS_MAX_USERS];
static volatile uint32_t ns_user_count;
static volatile uint32_t ns_lock;

typedef struct {
	volatile uint32_t state; /* 0 empty, 1 filling, 2 ready, 3 sending */
	uint32_t len;
	uint32_t seq; /* v7.1 FIFO order within class */
	bool prio; /* DHCP/ARP/DNS/ICMP: reserved slots + drain first */
	uint8_t data[NS_FRAME_MAX];
} NsTxSlot;
static NsTxSlot ns_tx[NS_TX_SLOTS];
static volatile bool ns_flush_requested;
static volatile uint32_t ns_tx_seq;
static uint32_t ns_walk_last_ms;
static uint32_t ns_ext_snap_tx, ns_ext_snap_rx; static HANDLE ns_title_seen_handle;
static volatile uint32_t ns_tx_queued, ns_tx_sent, ns_tx_dropped;
static volatile uint32_t ns_tx_completed, ns_tx_flushed, ns_tx_failed;
static volatile uint32_t ns_tx_no_complete;
static volatile uint32_t ns_tx_fwd_no_complete, ns_attach_seen, ns_capture_seen, ns_walk_found, ns_walk_nearmiss;
static volatile uint32_t ns_rx_delivered, ns_rx_filtered, ns_rx_no_user;
/* v5 recovery/capture counters (hook side bumps only). */
static volatile uint32_t ns_tx_not_forwarded_no_user;
static volatile uint32_t ns_getlink_original, ns_getlink_merged, ns_getlink_answered;
static volatile uint32_t ns_xmit_original;
static volatile uint32_t ns_teardown_count;
static volatile uint32_t ns_tx_mirrored, ns_rx_revalidate_fail;
static volatile uint32_t ns_user_evicted, ns_user_evict_race;
static volatile uint32_t ns_notify_pending_users[NS_MAX_USERS];
static volatile uint32_t ns_notify_pending_count;
static uint32_t ns_link_not_ready_since;
static uint32_t ns_xam_flags_before;
/* v6 NAT identity + wired-link tracking + frame samples. */
static AtNatState ns_nat;
static bool ns_nat_inited;
static volatile uint32_t ns_getlink_orig_ret;
static uint32_t ns_probe_ret; /* v7 latched probe-only, hook never writes */
static bool ns_probe_valid;
static volatile uint32_t ns_getlink_a0_hist[16]; /* v7 shape histogram */
static volatile uint32_t ns_xmit_orig_ok, ns_xmit_orig_err;
static volatile bool ns_eth_up = true;
static volatile bool ns_eth_down_seen;
static uint32_t ns_eth_candidate_since_ms;
static bool ns_eth_candidate_up = true;
static uint32_t ns_eth_down_since_ms;
static uint32_t ns_eth_transitions;
static uint32_t ns_link_cycle_up_at_ms; /* 0 = none scheduled */
static bool ns_revert_extended; /* v7 one extension on real traffic */
static uint32_t ns_getlink_probe_baseline[5];
static bool ns_getlink_probe_baselined;
static uint32_t ns_getlink_probe_last_ms;
typedef struct { uint8_t dir; uint16_t len; AtFrameInfo fi; } NsFrameSample;
static NsFrameSample ns_samples[128];
static volatile uint32_t ns_sample_head, ns_sample_logged;
static void ns_sample_frame(uint8_t dir, const uint8_t *f, uint32_t len)
{
	/* v7: do not let LAN FTP bulk consume sample ring (v6 all
	 * 48 samples identical FTP). Sample control/off-LAN only
	 * once title identity known. */
	{
		AtFrameInfo sfi;
		if (at_frame_classify(f, len, &sfi) &&
		    ns_nat.cfg.title_ip && ns_nat.cfg.title_mask &&
		    sfi.dst_ip && !sfi.is_arp && !sfi.is_dhcp &&
		    !sfi.is_dns && sfi.ip_proto != 1 &&
		    (sfi.dst_ip & ns_nat.cfg.title_mask) ==
			    (ns_nat.cfg.title_ip & ns_nat.cfg.title_mask) &&
		    (sfi.src_ip & ns_nat.cfg.title_mask) ==
			    (ns_nat.cfg.title_ip & ns_nat.cfg.title_mask))
			return;
	}
	uint32_t i = __sync_fetch_and_add(&ns_sample_head, 1) & 127u;
	ns_samples[i].dir = dir;
	ns_samples[i].len = (uint16_t)len;
	at_frame_classify(f, len, &ns_samples[i].fi);
} /* saved at claim, teardown restores bit 3 */
static uint8_t ns_title_mac[6];
static bool ns_title_mac_valid;
static bool ns_link_notified;
static bool ns_interface_claimed;
static bool ns_probed;
static uint32_t ns_targets[NS_H_COUNT];
static volatile uint32_t ns_hook_depth;
static volatile uint32_t ns_lock_dropped, ns_cb_calls, ns_reentrant;
static uint32_t ns_last_status_log_ms;
/* v53 Stage A delayed install: 0 idle, 1 waiting 60 s, 2 installing
 * one-by-one, 3 done, 4 failed/refused/aborted. */
static volatile uint32_t ns_stagea_state;
static volatile uint32_t ns_stagea_next; /* next detour index */
static uint32_t ns_stagea_start_tick;
static HANDLE *ns_title_handle; /* v4: XexExecutableModuleHandle ptr, read-only title-stability signal for Stage C install timing */
static uint32_t ns_title_stable_ms; /* installer thread only */
static uint32_t ns_stagea_inflight; /* set by boot guard; 10 = none */
static uint32_t ns_stagea_blacklist; /* per order-position mask */
static uint32_t ns_stagea_done;
static volatile uint32_t ns_activating; /* v55 single-flight activation */
static volatile bool ns_activation_failed; /* essential hooks missing */
/* Stage B mirror window state. Hook (DPC) side only bumps
 * counters + queues copies; plugin thread arms/reports/pings. */
static volatile bool ns_stageb_armed;
static volatile bool ns_stageb_done; /* one window per boot */
static volatile uint32_t ns_stageb_mirror_queued;
static volatile uint32_t ns_stageb_mirror_capped;
static volatile uint32_t ns_stageb_eth_xmit; /* original called */
static volatile uint32_t ns_stageb_eth_ret_nonzero;
static volatile uint32_t ns_mirror_seen, ns_mirror_skip_notworthy, ns_mirror_skip_no_frame, ns_mirror_skip_queue; /* v71 */
static volatile uint32_t ns_mirror_skip_arp, ns_mirror_skip_dhcp; /* v73: never mirror these while Ethernet carries */
static volatile uint32_t ns_mirror_deref_scanned, ns_mirror_deref_found; /* v73 NicXmit descriptor scan */
/* v73 Stage C auto-revert: activation tick (ns_tick_ms), verified
 * inbound = frame delivered to an XNet user in netstack_rx_deliver
 * (plugin ping replies excluded). Force flag makes verified never
 * count, so the revert path is testable with Ethernet connected.
 * ns_reverted latches pass-through for the rest of the boot. */
static uint32_t ns_activated_tick, ns_force_check_tick;
static volatile bool ns_verified_inbound, ns_inbound_seen;
static bool ns_revert_released; /* F3 release-edge latch */
static uint32_t ns_tx_data_sent, ns_rx_data_delivered_shell;
static volatile bool ns_force_revert, ns_reverted;
static volatile uint32_t ns_rx_oversize, ns_translate_dropped;
static uint32_t ns_stageb_start_ms, ns_stageb_last_report_ms;
static uint32_t ns_stageb_ping_sent, ns_stageb_ping_seq;
static uint32_t ns_stageb_snap_hook[NS_H_COUNT];
static uint32_t ns_stageb_snap_rx_frames;
static uint32_t ns_stageb_snap_ping_replies, ns_stageb_snap_arp_seen;
static char ns_stage_letter(void)
{
	return g_ns_stage == 3 ? 'C' : g_ns_stage == 2 ? 'B' : 'A';
}


// ---- v49 Gate 1 (boot guard + breadcrumb ring) + Gate 2 Stage A ----
// Gate 1: before any risky netstack step (detour install, XAM claim,
// link notify) a marker file anytether_netstack_risky.txt is written and
// flushed in the home dir only (v49; first alive-marker dir, beside
// the log). It is cleared only after 60 s of stable running (flush
// thread, real tick), and that clean completion also resets strikes.
// At boot, a leftover marker in ANY search dir means the previous
// risky phase never proved stable (freeze/crash/power loss):
// strike++ in anytether_netstack_strikes.txt (home dir), marker
// consumed everywhere, netstack disabled for that boot. At 2 strikes
// the guard enters safe mode. v49: any clean 60 s run with no risky
// phase resets strikes to zero, safe mode included, so the guard can
// never loop forever on an invisible strikes file.
// Breadcrumbs: RAM ring of {seq, tick, stage, counter}; pushes are
// RAM-only (hook-safe). A separate thread flushes the latest entry to
// a tiny fixed-size slot anytether_breadcrumb.txt every 100 ms, only
// while the risky phase is active, so a freeze leaves the last stage
// reached without the risky code itself doing file I/O per step.
// Gate 2 Stage A: anytether_netstack_stage.txt holds A/B/C (default
// off when absent/invalid). A installs the detours as pure
// pass-through: no interception, no XAM patch, no link notify, no
// TX/RX, no title-MAC adoption - it only logs hook counts/args,
// CNicUsers and the XAM flags word. B is A plus a bounded
// mirror/ping test window (below), still pass-through, own MAC.
// C (v55) installs the same
// delayed detours, then activates after DHCP: XAM claim, user
// walk/capture, link ACTIVE notify, TX/RX forwarding + counters.
// v53: v50 installed all 10 at
// boot and froze at boot, so probe+install now run on a dedicated
// thread 60 s after plugin start (Aurora stable), one detour every
// 30 s with breadcrumb/log/stage before and after each.
// v53-gate1-pure-begin
enum {
	NS_CRUMB_PROBE = 0, NS_CRUMB_RISKY_BEGIN, NS_CRUMB_DETOUR_BEFORE,
	NS_CRUMB_DETOUR_DONE, NS_CRUMB_XAM_BEFORE, NS_CRUMB_XAM_DONE,
	NS_CRUMB_WALK, NS_CRUMB_LINK_NOTIFY, NS_CRUMB_HOOK_FIRST,
	NS_CRUMB_ACTIVE, NS_CRUMB_STAGEA, NS_CRUMB_STABLE_CLEAR,
	NS_CRUMB_RISKY_FAIL, NS_CRUMB_COUNT
};
static const char *const ns_crumb_names[NS_CRUMB_COUNT] = {
	"probe", "risky-begin", "detour-before", "detour-done",
	"xam-before", "xam-done", "walk-users", "link-notify",
	"hook-first", "active", "stagea-install", "stable-clear",
	"risky-fail"
};
#define NS_CRUMB_RING 64u /* power of two */
typedef struct {
	volatile uint32_t seq; /* published last; 0 = empty slot */
	uint32_t tick_ms;
	uint16_t stage;
	uint16_t counter;
} NsCrumb;
static NsCrumb ns_crumbs[NS_CRUMB_RING];
static volatile uint32_t ns_crumb_seq;
static void ns_crumb_push(uint16_t stage, uint16_t counter, uint32_t tick_ms)
{
	uint32_t seq = __sync_add_and_fetch(&ns_crumb_seq, 1u);
	NsCrumb *c = &ns_crumbs[seq & (NS_CRUMB_RING - 1u)];
	c->tick_ms = tick_ms;
	c->stage = stage;
	c->counter = counter;
	__sync_synchronize();
	c->seq = seq;
}
static bool ns_crumb_latest(NsCrumb *out)
{
	uint32_t seq = ns_crumb_seq;
	if (!seq)
		return false;
	NsCrumb *c = &ns_crumbs[seq & (NS_CRUMB_RING - 1u)];
	out->tick_ms = c->tick_ms;
	out->stage = c->stage;
	out->counter = c->counter;
	out->seq = c->seq;
	/* Torn read (slot rewritten mid-copy): report the seq we saw;
	 * the next 100 ms flush corrects it. Never block a freeze. */
	return out->seq != 0;
}


static volatile bool ns_risky_active;
static uint32_t ns_risky_since_tick; /* ns_tick_ms at risky-begin (real time) */
static volatile uint32_t ns_risky_clear_claimed; /* one-shot 60 s clear */
static volatile uint32_t ns_flush_thread_running;
static uint32_t ns_strikes; /* strikes as of this boot / last reset */
static uint32_t ns_tick_ms(void)
{
	uint64_t t = 0;
	KeQuerySystemTime(&t); /* 100 ns units */
	return (uint32_t)(t / 10000u);
}
/* v55 guard content helpers: clearing = overwrite CLEAR/"0" in
 * every existing copy + home, verified by re-reading content. */
static bool ns_guard_any_risky(uint32_t *copies_out)
{
	bool risky = false; uint32_t copies = 0;
	for (uint32_t i = 0; i < aw_dir_count(); i++) {
		char buf[96]; uint32_t len = 0;
		if (!aw_read_file_dir(i, "anytether_netstack_risky.txt", buf, sizeof buf, &len))
			continue;
		copies++;
		if (at_ns_marker_state(buf, len)) risky = true;
	}
	if (copies_out) *copies_out = copies;
	return risky;
}
static uint32_t ns_guard_read_strikes(bool *exists_out)
{
	uint32_t best = 0; bool exists = false;
	for (uint32_t i = 0; i < aw_dir_count(); i++) {
		char buf[32]; uint32_t len = 0;
		if (!aw_read_file_dir(i, "anytether_netstack_strikes.txt", buf, sizeof buf, &len))
			continue;
		exists = true;
		uint32_t v = at_ns_parse_strikes(buf, len, true);
		if (v > best) best = v;
	}
	if (exists_out) *exists_out = exists;
	return best;
}
static bool ns_guard_write_marker(bool risky, const char *why)
{
	char buf[96];
	int n = aw_snprintf(buf, sizeof buf, "%s v2 phase=%s tick_ms=%u strikes=%u\n",
		risky ? "RISKY" : "CLEAR", why,
		(unsigned)ns_tick_ms(), (unsigned)ns_strikes);
	if (n <= 0) return false;
	bool home = aw_write_file_home("anytether_netstack_risky.txt", buf, (uint32_t)n);
	aw_write_file_existing("anytether_netstack_risky.txt", buf, (uint32_t)n);
	return home && ns_guard_any_risky(0) == risky;
}
static bool ns_guard_write_strikes(uint32_t value)
{
	char buf[16];
	int n = aw_snprintf(buf, sizeof buf, "%u\n", (unsigned)value);
	if (n <= 0) return false;
	bool home = aw_write_file_home("anytether_netstack_strikes.txt", buf, (uint32_t)n);
	aw_write_file_existing("anytether_netstack_strikes.txt", buf, (uint32_t)n);
	return home && ns_guard_read_strikes(0) == value;
}

/* v53 detour progress persistence: content-based like the guard
 * marker (delete does not stick). Written home + every existing
 * copy, verified by re-reading. */
static void ns_detour_state_read(void)
{
	ns_stagea_inflight = AT_NS_STAGEA_NONE;
	ns_stagea_blacklist = 0; ns_stagea_done = 0;
	for (uint32_t i = 0; i < aw_dir_count(); i++) {
		char buf[128]; uint32_t len = 0;
		if (!aw_read_file_dir(i, "anytether_netstack_detours.txt", buf, sizeof buf, &len))
			continue;
		uint32_t inf, bl, dn;
		at_ns_detour_state_parse(buf, len, &inf, &bl, &dn);
		ns_stagea_blacklist |= bl; ns_stagea_done |= dn;
		if (inf < AT_NS_STAGEA_NONE) ns_stagea_inflight = inf;
	}
	ns_stagea_done &= ~ns_stagea_blacklist;
}
static bool ns_detour_state_write(void)
{
	char buf[128];
	int n = aw_snprintf(buf, sizeof buf,
		"v2 inflight=%u blacklist=0x%03X done=0x%03X\n",
		(unsigned)ns_stagea_inflight, (unsigned)ns_stagea_blacklist,
		(unsigned)ns_stagea_done);
	if (n <= 0) return false;
	bool home = aw_write_file_home("anytether_netstack_detours.txt", buf, (uint32_t)n);
	aw_write_file_existing("anytether_netstack_detours.txt", buf, (uint32_t)n);
	uint32_t inf = ns_stagea_inflight, bl = ns_stagea_blacklist, dn = ns_stagea_done;
	ns_detour_state_read();
	return home && ns_stagea_inflight == inf &&
		ns_stagea_blacklist == bl && ns_stagea_done == dn;
}
static void ns_crumb(uint16_t stage, uint16_t counter)
{
	if (ns_risky_active)
		ns_crumb_push(stage, counter, ns_tick_ms());
}
/* Fixed 128-byte slot, space-padded: same size every flush, so the
 * file never grows and a torn write still shows seq/stage early. */
#define NS_CRUMB_SLOT_BYTES 128u
static void ns_crumb_flush_once(void)
{
	NsCrumb c;
	if (!ns_crumb_latest(&c))
		return;
	char buf[NS_CRUMB_SLOT_BYTES];
	for (uint32_t i = 0; i < sizeof buf; i++)
		buf[i] = ' ';
	int n = aw_snprintf(buf, sizeof buf,
		"v2 breadcrumb seq=%u stage=%u %s counter=%u tick_ms=%u risky=%u strikes=%u\n",
		(unsigned)c.seq, (unsigned)c.stage,
		c.stage < NS_CRUMB_COUNT ? ns_crumb_names[c.stage] : "?",
		(unsigned)c.counter, (unsigned)c.tick_ms,
		(unsigned)ns_risky_active, (unsigned)ns_strikes);
	if (n > 0 && (uint32_t)n < sizeof buf)
		buf[n] = ' '; /* aw_snprintf NUL: keep the slot fixed-size */
	aw_write_file_home_once("anytether_breadcrumb.txt", buf, sizeof buf);
}
static void ns_risky_maybe_clear(void);
static uint32_t ns_crumb_flush_thread(void *context)
{
	(void)context;
	for (;;) {
		uint32_t flushed_seq = 0;
		while (ns_risky_active) {
			int64_t d = -1000000LL; /* 100 ms */
			KeDelayExecutionThread(0, 0, &d);
			/* v49: 60 s clear lives here, on real tick, so it
			 * fires even if the plugin thread is stuck in a
			 * USB session and never polls. */
			ns_risky_maybe_clear();
			if (ns_crumb_seq != flushed_seq) {
				flushed_seq = ns_crumb_seq;
				ns_crumb_flush_once();
			}
		}
		ns_crumb_flush_once(); /* final state of the risky phase */
		__sync_lock_release(&ns_flush_thread_running);
		__sync_synchronize();
		/* A new risky phase may have started while we exited and
		 * seen us still running; reclaim the role instead of
		 * leaving it without a flusher (Dekker pair with
		 * ns_risky_begin). */
		if (!ns_risky_active ||
		    !__sync_bool_compare_and_swap(&ns_flush_thread_running, 0, 1))
			break;
	}
	return 0;
}
/* Enter the risky phase: marker on disk BEFORE any detour/XAM/link
 * step. Fail-closed: no marker or no flush thread, no risky step. */
static bool ns_risky_begin(const char *why)
{
	if (ns_risky_active)
		return true;
	if (!ns_guard_write_marker(true, why)) {
		aw_plugin_log("netstack: v2 RISKY marker write FAILED (%s), refusing risky step", why);
		return false;
	}
	ns_risky_since_tick = ns_tick_ms();
	ns_risky_clear_claimed = 0;
	ns_risky_active = true;
	ns_crumb(NS_CRUMB_RISKY_BEGIN, (uint16_t)g_ns_stage);
	ns_crumb_flush_once(); /* slot is current before the first step */
	__sync_synchronize();
	if (__sync_bool_compare_and_swap(&ns_flush_thread_running, 0, 1)) {
		HANDLE thread = 0;
		uint32_t thread_id = 0;
		/* System thread on HW5 (plugin thread is HW4): mask in
		 * the flags' top byte, as xsdk's plugin entry does. */
		uint32_t flags = 0x2u | ((1u << 5) << 24);
		NTSTATUS st = ExCreateThread(&thread, 16u * 1024u, &thread_id,
			0, (void *)ns_crumb_flush_thread, 0, flags);
		if (st < 0) {
			aw_plugin_log("netstack: v2 breadcrumb thread create FAILED 0x%08X, refusing risky step",
				(unsigned)st);
			__sync_lock_release(&ns_flush_thread_running);
			ns_risky_active = false;
			ns_guard_write_marker(false, "thread-create-failed");
			return false;
		}
		(void)NtClose(thread);
		aw_plugin_log("netstack: v2 breadcrumb flush thread started (100 ms, fixed slot, risky phase only)");
	}
	aw_plugin_log("netstack: v2 risky phase begin (%s), marker written in home dir mask 0x%02X, clears after 60 s stable", why, (unsigned)aw_home_dir_mask());
	breadcrumb_ex("netstack risky phase", true);
	return true;
}
/* 60 s alive with the marker down = stable: clear marker, reset
 * strikes, end the risky phase. v49: driven by the breadcrumb flush
 * thread (100 ms, real system tick) and by netstack_poll as backup;
 * one-shot claim so the two never double-clear. Deletes sweep every
 * search dir (legacy v48 stray copies included) and are verified:
 * if a copy survives, the claim is released and the next tick
 * retries instead of leaving a leftover for the next boot. */
static void ns_risky_maybe_clear(void)
{
	if (!ns_risky_active ||
	    ns_tick_ms() - ns_risky_since_tick < 60000u)
		return;
	if (!__sync_bool_compare_and_swap(&ns_risky_clear_claimed, 0, 1))
		return;
	ns_crumb(NS_CRUMB_STABLE_CLEAR, 0);
	if (!ns_guard_write_strikes(0) ||
	    !ns_guard_write_marker(false, "stable-60s")) {
		aw_plugin_log("netstack: v2 CLEAR/strikes-0 write did not stick, retrying next tick");
		__sync_lock_release(&ns_risky_clear_claimed);
		return;
	}
	ns_strikes = 0;
	ns_risky_active = false;
	aw_plugin_log("netstack: v2 60 s stable, risky marker cleared, strikes reset");
	breadcrumb_ex("netstack stable, marker cleared", true);
}
static void ns_risky_poll(void) { ns_risky_maybe_clear(); }
/* v49 clean-run strike reset: a boot that stays up 60 s with no
 * risky phase and no marker proves the console is stable, so strikes
 * reset to zero - including on a boot-disabled / safe-mode boot,
 * which previously could only be cleared by hand-deleting a strikes
 * file the user could not even see (it was in HDD root, not Apps).
 * Own thread: netstack_poll never runs when the guard disabled
 * netstack, which is exactly the boot that needs the reset. */
static uint32_t ns_clean_reset_thread(void *context)
{
	(void)context;
	for (uint32_t i = 0; i < 60; i++) {
		int64_t d = -10000000LL; /* 1 s */
		KeDelayExecutionThread(0, 0, &d);
		if (ns_risky_active)
			return 0; /* risky clear owns the reset now */
	}
	if (ns_risky_active || ns_guard_any_risky(0))
		return 0;
	if (!ns_guard_write_strikes(0) ||
	    !ns_guard_write_marker(false, "clean-60s")) {
		aw_plugin_log("netstack: v2 clean-run CLEAR/strikes-0 write did not stick");
		return 0;
	}
	if (ns_strikes)
		aw_plugin_log("netstack: v2 clean 60 s run, strikes %u reset to 0 (next boot may retry)",
			(unsigned)ns_strikes);
	ns_strikes = 0;
	return 0;
}
static void ns_start_clean_reset(void)
{
	HANDLE thread = 0;
	uint32_t thread_id = 0;
	uint32_t flags = 0x2u | ((1u << 5) << 24); /* HW5, as flush thread */
	NTSTATUS st = ExCreateThread(&thread, 16u * 1024u, &thread_id,
		0, (void *)ns_clean_reset_thread, 0, flags);
	if (st < 0)
		aw_plugin_log("netstack: v2 clean-reset thread create FAILED 0x%08X",
			(unsigned)st);
	else
		(void)NtClose(thread);
}
/* Boot guard, run once early in plugin_main (before mode/netstack
 * decisions): consume a leftover marker into the strikes file.
 * v49: marker/strikes are looked for in EVERY search dir (legacy v48
 * stray copies in HDD/USB root are consumed and deleted), but new
 * strikes are written only to the home dir beside the log. */
static void netstack_boot_guard(void)
{
	uint32_t copies = 0;
	bool marker = ns_guard_any_risky(&copies);
	ns_detour_state_read();
	if (ns_stagea_inflight < AT_NS_STAGEA_NONE) {
		/* v53: previous boot froze (or lost power) with detour
		 * position N in flight. Blacklist N, clear inflight,
		 * do NOT strike/disable: the installer continues at
		 * N+1 this boot, mapping all 10 with one power cycle
		 * per freeze. */
		uint32_t pos = ns_stagea_inflight;
		uint32_t idx = at_ns_stagea_order[pos];
		ns_stagea_blacklist |= 1u << pos;
		ns_stagea_done &= ~(1u << pos);
		ns_stagea_inflight = AT_NS_STAGEA_NONE;
		bool persisted = ns_detour_state_write();
		ns_strikes = ns_guard_read_strikes(0);
		g_ns_boot_disabled = !persisted;
		g_ns_safe_mode = false;
		aw_plugin_log("netstack: v2 FREEZE POINT in-flight detour %u/%u %s blacklisted (blacklist 0x%03X done 0x%03X), continuing with next detour this boot%s",
			(unsigned)(pos + 1u), (unsigned)NS_H_COUNT, ns_names[idx],
			(unsigned)ns_stagea_blacklist, (unsigned)ns_stagea_done,
			persisted ? "" : " - PERSIST FAILED, netstack disabled this boot");
		if (persisted && marker)
			ns_guard_write_marker(false, "inflight-blacklist");
		if (ns_strikes)
			ns_start_clean_reset();
		return;
	}
	bool strikes_exists = false;
	uint32_t strikes = ns_guard_read_strikes(&strikes_exists);
	uint32_t new_strikes; bool disable_boot, safe_mode;
	at_ns_boot_guard_decide(marker, strikes, &new_strikes, &disable_boot, &safe_mode);
	ns_strikes = new_strikes;
	g_ns_boot_disabled = disable_boot;
	g_ns_safe_mode = safe_mode;
	aw_plugin_log("netstack: v2 boot guard home mask 0x%02X marker_copies %u risky_content %u strikes %u",
		(unsigned)aw_home_dir_mask(), (unsigned)copies,
		(unsigned)marker, (unsigned)strikes);
	if (marker) {
		bool persisted = ns_guard_write_strikes(new_strikes);
		aw_plugin_log("netstack: v2 BOOT GUARD leftover RISKY marker: strike %u (was %u), netstack disabled this boot%s",
			(unsigned)new_strikes, (unsigned)strikes,
			safe_mode ? ", SAFE MODE" : "");
		if (persisted) {
			if (!ns_guard_write_marker(false, "boot-guard-consume"))
				aw_plugin_log("netstack: v2 CLEAR write did not stick in some dir");
		} else
			aw_plugin_log("netstack: v2 strikes write FAILED, keeping RISKY marker (fail-safe)");
	} else if (safe_mode) {
		aw_plugin_log("netstack: v2 BOOT GUARD safe mode (%u strikes), netstack disabled", (unsigned)new_strikes);
	} else if (new_strikes) {
		aw_plugin_log("netstack: v2 boot guard %u strike(s) on file, marker CLEAR, netstack allowed this boot", (unsigned)new_strikes);
	} else {
		aw_plugin_log("netstack: v2 boot guard marker CLEAR, strikes 0, netstack allowed");
	}
	if (new_strikes)
		ns_start_clean_reset();
}
static uint32_t netstack_read_stage(void)
{
	char buf[32];
	if (!aw_file_exists("anytether_netstack_stage.txt"))
		return 0;
	uint32_t len = aw_read_file("anytether_netstack_stage.txt", buf, sizeof buf);
	uint32_t stage = at_ns_parse_stage(buf, len);
	if (!stage)
		aw_plugin_log("netstack: v2 anytether_netstack_stage.txt present but no A/B/C, stage off");
	return stage;
}

// Bounded spin: hooks may run at DPC level, where spinning forever on a
// lock held by the preempted plugin thread would deadlock the core.
// Giving up degrades to a missed registration/completion, never a hang.
static bool ns_lock_acquire(void)
{
	for (uint32_t i = 0; i < 100000; i++)
		if (!__sync_lock_test_and_set(&ns_lock, 1u))
			return true;
	ns_lock_dropped++;
	return false;
}
static void ns_lock_release(void)
{
	__sync_lock_release(&ns_lock);
}
static bool ns_ptr_ok(uint32_t p)
{
	return p >= 0x80000000u && p < 0xA0000000u && (p & 3u) == 0;
}
/* v5: CNicUser/attach-info/callbacks/ctx live in title memory on
 * hardware (user object 0x3A0C6B88, g_NicEmac+0/+4 and NicXmit
 * a0); the kernel-only gate above rejected the real user in
 * every version (users=0). User-side pointers use the wider
 * plausible span; detour targets keep the kernel gate. Every
 * dereference is still MmIsAddressValid-checked. */
static bool ns_user_ptr_ok(uint32_t p)
{
	return at_ns_user_ptr_plausible(p);
}
static bool ns_mac_valid(const uint8_t *m)
{
	if (m[0] & 1u)
		return false;
	uint32_t any = 0, all = 0xFF;
	for (int i = 0; i < 6; i++) {
		any |= m[i];
		all &= m[i];
	}
	return any != 0 && all != 0xFF;
}
static void ns_flush_icache(const void *addr, uint32_t len)
{
	uintptr_t p = (uintptr_t)addr & ~(uintptr_t)31;
	uintptr_t end = (uintptr_t)addr + len;
	for (uintptr_t q = p; q < end; q += 32)
		__asm__ volatile("dcbst 0, %0" : : "r"(q) : "memory");
	__asm__ volatile("sync" : : : "memory");
	for (uintptr_t q = p; q < end; q += 32)
		__asm__ volatile("icbi 0, %0" : : "r"(q) : "memory");
	__asm__ volatile("sync" : : : "memory");
	__asm__ volatile("isync" : : : "memory");
}
// 16-byte PPC far jump via r0/CTR: lis r0,hi; ori r0,r0,lo; mtctr
// r0; bctr. Clobbers r0/CTR (volatile); LR untouched. Published by
// ns_install_detour with the v53 spin-trap sequence, not plain stores.
// Relocate one prologue instruction into the trampoline (v46, v53 fix).
// Verbatim: mflr/mtlr, stwu/stw/std, lis/addi, blr/bclr/bcctr/bcctrl
// (LR/CTR untouched by the copy, so they behave exactly as in place).
// Relative b: far jump via r0/CTR, LR untouched.
// Relative bl (e.g. mflr r12; bl __savegprlr_N at +4 in NicAttach/
// NicXmit/NicGetOpt/NicSetOpt): LR held in r11 across bcctrl and
// restored after. r11 is volatile, not an argument register
// (r3-r10), not callee-saved; ns_install_detour refuses the detour
// if an earlier stolen instruction writes r11, so nothing live is
// clobbered. r12 is NOT touched (it holds the mflr capture that
// __savegprlr stores). r0/CTR are volatile and already clobbered
// by the far jump into the hook, so they need no preservation.
// v53: NO expansion writes stack/red-zone slots. v46 saved r0/LR at
// -0x30/-0x38(r1) before the prologue stwu - exactly where
// __savegprlr_N stores r27/r26 (r31=-0x10, r30=-0x18, r29=-0x20,
// r28=-0x28, r27=-0x30, r26=-0x38; cf. the inline saves in the
// NicGetLinkState prologue). The post-call std r0,-0x30(r1)
// clobbered the saved-r27 slot and the epilogue restored garbage
// into callee-saved r27 in the caller: first NicXmit call from the
// XNet DPC froze the console, NicAttach froze on its first call in
// soak. Functions saving only r28+ (slots above -0x30) or never
// called during their observe window passed, which is why
// GetOpt/SetOpt (same bl shape) did not freeze v52 mapping.
// Relative bc/bcl: inverted-condition bc (same CTR-decrement and CR
// test, LK cleared) skips a far jump; CTR is therefore decremented
// exactly once by the original test and only then reused for the far
// target. bcl sets LR to the trampoline continuation before bctr.
// Returns words written, or 0 if unrelocatable (bc testing both CTR
// and CR: its negation is not a single bc).
static uint32_t ns_relocate(uint32_t *dst, uint32_t insn, uint32_t insn_addr)
{
	uint32_t op = insn >> 26;
	if ((op != 18 && op != 16) || (insn & 2u)) { /* not relative b/bc */
		dst[0] = insn;
		return 1;
	}
	uint32_t lk = insn & 1u;
	if (op == 18) { /* b/bl: 24-bit signed offset */
		uint32_t offset = insn & 0x03FFFFFCu;
		if (offset & 0x02000000u)
			offset |= 0xFC000000u;
		uint32_t target = insn_addr + offset;
		dst[0] = 0x3C000000u | (target >> 16);  /* lis r0, hi */
		dst[1] = 0x60000000u | (target & 0xFFFFu); /* ori r0, r0, lo */
		dst[2] = 0x7C0903A6u;                   /* mtctr r0 */
		if (!lk) {
			dst[3] = 0x4E800420u;           /* bctr, LR untouched */
			return 4;
		}
		/* bl: LR in r11 across bcctrl, no stack slots. */
		dst[3] = 0x7D6802A6u;                   /* mflr r11 */
		dst[4] = 0x4E800421u;                   /* bcctrl (LR = dst+5) */
		dst[5] = 0x7D6803A6u;                   /* mtlr r11 */
		return 6;
	}
	/* bc/bcl: 14-bit signed offset, BO/BI preserved. */
	uint32_t bo = (insn >> 21) & 0x1Fu;
	uint32_t bi = (insn >> 16) & 0x1Fu;
	uint32_t offset = insn & 0x0000FFFCu;
	if (offset & 0x00008000u)
		offset |= 0xFFFF0000u;
	uint32_t target = insn_addr + offset;
	/* BO: 16 = don't test CR, 8 = CR true, 4 = don't decrement CTR,
	 * 2 = CTR==0 (else CTR!=0), 1 = predict taken. Invert the one
	 * tested condition; both tested is unrelocatable here. */
	uint32_t inv_bo;
	if ((bo & 16u) && !(bo & 4u))
		inv_bo = bo ^ 2u;               /* CTR-only: flip CTR test */
	else if (bo & 4u)
		inv_bo = (bo & 16u) ? 20u : (bo ^ 8u); /* CR-only/always */
	else
		return 0;                       /* CTR and CR both tested */
	uint32_t words = lk ? 8u : 5u;
	uint32_t skip = (uint32_t)(uintptr_t)(dst + words);
	/* Inverted bc to skip (relative, LK=0): decrements CTR exactly
	 * as the original would, branches when original would not. */
	uint32_t rel = skip - (uint32_t)(uintptr_t)dst;
	dst[0] = 0x40000000u | (inv_bo << 21) | (bi << 16) | (rel & 0xFFFCu);
	uint32_t u = 1;
	if (lk) { /* LR = continuation, as bcl would set it */
		dst[u++] = 0x3C000000u | (skip >> 16);      /* lis r0, hi */
		dst[u++] = 0x60000000u | (skip & 0xFFFFu);  /* ori r0, r0, lo */
		dst[u++] = 0x7C0803A6u;                     /* mtlr r0 */
	}
	dst[u++] = 0x3C000000u | (target >> 16);            /* lis r0, hi */
	dst[u++] = 0x60000000u | (target & 0xFFFFu);        /* ori r0, r0, lo */
	dst[u++] = 0x7C0903A6u;                             /* mtctr r0 */
	dst[u++] = 0x4E800420u;                             /* bctr */
	return u;
}
/* v53: does this instruction write r11? The bl expansion holds LR
 * in r11, so a stolen instruction before the bl that writes r11
 * (value live across the call) makes the detour unsafe: refuse it.
 * Conservative decode: RT-field destinations for the common
 * immediate/load opcodes, RA-field for op-31 logical/move forms
 * (mr/or/and/xor/... write RA), RT for op-31 arithmetic. Over-
 * refusing is safe; prologues are mflr/bl/stwu/mr in practice. */
static bool ns_insn_writes_r11(uint32_t insn)
{
	uint32_t op = insn >> 26;
	uint32_t rt = (insn >> 21) & 31u;
	uint32_t ra = (insn >> 16) & 31u;
	switch (op) {
	case 14: case 15: case 24: case 25: case 26: case 27:
	case 28: case 29: case 32: case 33: case 34: case 35:
	case 40: case 41: case 42: case 43: case 58:
		return rt == 11u;
	case 31: {
		uint32_t xo = (insn >> 1) & 0x3FFu;
		if (xo == 444u || xo == 28u || xo == 60u || xo == 316u ||
		    xo == 412u || xo == 284u || xo == 26u || xo == 536u ||
		    xo == 792u || xo == 824u || xo == 922u || xo == 986u)
			return ra == 11u; /* or/and/xor/slw/srw/extsb/... */
		return rt == 11u; /* mflr/add/subf/... write RT */
	}
	default:
		return false;
	}
}

/* Relative b/bc target, or false if not a relative branch. A target
 * inside the stolen 16-byte prologue must never be detoured: the
 * relocated far jump would land on the detour jump itself (loop). */
static bool ns_branch_target(uint32_t insn, uint32_t insn_addr, uint32_t *out)
{
	uint32_t op = insn >> 26;
	if ((op != 18 && op != 16) || (insn & 2u))
		return false;
	uint32_t offset;
	if (op == 18) {
		offset = insn & 0x03FFFFFCu;
		if (offset & 0x02000000u) offset |= 0xFC000000u;
	} else {
		offset = insn & 0x0000FFFCu;
		if (offset & 0x00008000u) offset |= 0xFFFF0000u;
	}
	*out = insn_addr + offset;
	return true;
}
static bool ns_install_detour(int idx, uint32_t target, uint32_t hook_addr)
{
	NsHook *h = &ns_hooks[idx];
	if (h->installed || !ns_ptr_ok(target))
		return false;
	uint32_t *src = (uint32_t *)(uintptr_t)target;
	for (int i = 0; i < 4; i++)
		h->original[i] = src[i];
	/* Already a far jump (e.g. NetUsb360 loaded): never double-hook. */
	if ((h->original[0] & 0xFFFF0000u) == 0x3C000000u &&
	    (h->original[1] & 0xFFFF0000u) == 0x60000000u &&
	    h->original[2] == 0x7C0903A6u && h->original[3] == 0x4E800420u) {
		aw_plugin_log("netstack: %s already detoured, skipping (coexistence)",
			ns_names[idx]);
		return false;
	}
	for (int i = 0; i < 4; i++) {
		uint32_t bt;
		if (ns_branch_target(h->original[i], target + (uint32_t)(4 * i), &bt) &&
		    bt >= target && bt < target + 16) {
			aw_plugin_log("netstack: v2 %s prologue branch at +%d targets stolen range 0x%08X, not detouring",
				ns_names[idx], i * 4, (unsigned)bt);
			return false;
		}
	}
	/* v53: bl expansion holds LR in r11; refuse if an earlier
	 * stolen instruction writes r11 (live across the call). */
	for (int i = 0; i < 4; i++) {
		uint32_t w = h->original[i];
		if ((w >> 26) == 18u && (w & 1u) && !(w & 2u)) {
			for (int j = 0; j < i; j++)
				if (ns_insn_writes_r11(h->original[j])) {
					aw_plugin_log("netstack: v2 %s prologue writes r11 at +%d before bl at +%d, not detouring (LR held in r11)",
						ns_names[idx], j * 4, i * 4);
					return false;
				}
		}
	}
	uint32_t used = 0;
	for (int i = 0; i < 4; i++) {
		uint32_t n = ns_relocate(h->trampoline + used, h->original[i],
			target + (uint32_t)(4 * i));
		if (!n || used + n + 4 > 64) {
			aw_plugin_log("netstack: v2 %s prologue insn %08X at +%d unrelocatable, not detouring",
				ns_names[idx], h->original[i], i * 4);
			return false;
		}
		used += n;
	}
	/* Return to target+16 via r0/CTR (volatile; no stack slots). */
	uint32_t back = target + 16;
	h->trampoline[used++] = 0x3C000000u | (back >> 16);
	h->trampoline[used++] = 0x60000000u | (back & 0xFFFFu);
	h->trampoline[used++] = 0x7C0903A6u;            /* mtctr r0 */
	h->trampoline[used++] = 0x4E800420u;            /* bctr */
	/* v53: dump the exact trampoline words before publishing, so
	 * the console log proves which expansion ran (installer /
	 * activation thread only, never hook context). */
	aw_plugin_log("netstack: v2 %s trampoline %u words %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
		ns_names[idx], (unsigned)used,
		(unsigned)h->trampoline[0], (unsigned)h->trampoline[1],
		(unsigned)h->trampoline[2], (unsigned)h->trampoline[3],
		(unsigned)h->trampoline[4], (unsigned)h->trampoline[5],
		(unsigned)h->trampoline[6], (unsigned)h->trampoline[7],
		(unsigned)h->trampoline[8], (unsigned)h->trampoline[9],
		(unsigned)h->trampoline[10], (unsigned)h->trampoline[11]);
	ns_flush_icache(h->trampoline, used * 4);
	h->target = target;
	/* Publish the jump (v53 spin-trap). NicXmit is hot (XNet DPC):
	 * a torn 16-byte patch could be executed mid-write on another
	 * core, and every torn prefix/suffix mix is unsafe (e.g.
	 * lis/ori + stwu/mr skips __savegprlr). So: word0 = b . spin
	 * trap first, flush; write words 1-3, flush; word0 = lis
	 * last, flush. A concurrent entrant sees the old prologue,
	 * spins briefly at word0, or takes the full jump to the hook.
	 * The spin is bounded by the installer's own writes on
	 * another hardware thread; icbi visibility is the same
	 * mechanism the v52 patch already relied on. Residual risk:
	 * a thread already past word0 fetching words 1-3 mid-patch
	 * (microsecond window, no core-quiesce available to a
	 * plugin); Stage A timing (60 s settle, one per 30 s) and
	 * the in-flight blacklist still bound the damage. */
	volatile uint32_t *vsrc = (volatile uint32_t *)(uintptr_t)target;
	/* v7.1 P0-1: installed+barrier BEFORE publishing jump, so a
	 * concurrent entrant never sees hook with installed=false
	 * and returns 0 without calling original. */
	h->installed = true;
	__sync_synchronize();
	__asm__ volatile("sync" : : : "memory");
	__asm__ volatile("isync" : : : "memory");
	vsrc[0] = 0x48000000u;                          /* b . spin trap */
	ns_flush_icache(src, 16);
	vsrc[1] = 0x60000000u | (hook_addr & 0xFFFFu);  /* ori r0, r0, lo */
	vsrc[2] = 0x7C0903A6u;                          /* mtctr r0 */
	vsrc[3] = 0x4E800420u;                          /* bctr */
	ns_flush_icache(src, 16);
	vsrc[0] = 0x3C000000u | (hook_addr >> 16);      /* lis r0, hi */
	ns_flush_icache(src, 16);
	return true;
}
static uint32_t ns_call_original(int idx, uint32_t a0, uint32_t a1, uint32_t a2,
	uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7)
{
	typedef uint32_t (*Fn)(uint32_t, uint32_t, uint32_t, uint32_t,
		uint32_t, uint32_t, uint32_t, uint32_t);
	return ((Fn)(uintptr_t)ns_hooks[idx].trampoline)(a0, a1, a2, a3,
		a4, a5, a6, a7);
}
// NIC_ATTACH_INFO (0x1C bytes): DeviceFlags, ReceiveFilterMask,
// CallbackContext, ReceiveCallback, XmitComplete, LinkState, unknown.
static bool ns_parse_attach_info(uint32_t ai, NsUser *out)
{
	if (!ns_user_ptr_ok(ai) ||
	    !MmIsAddressValid((const void *)(uintptr_t)ai) ||
	    !MmIsAddressValid((const void *)(uintptr_t)(ai + 0x18)))
		return false;
	const uint32_t *w = (const uint32_t *)(uintptr_t)ai;
	uint32_t flags = w[0], mask = w[1], ctx = w[2];
	uint32_t recv = w[3], xcomp = w[4], link = w[5];
	/* Strict (audit P0): only the two recorded masks, and every
	 * callback we may call must be pointer-valid; ctx valid or 0.
	 * Data matching by accident must never be called. v5: the
	 * plausible span includes title memory (hw user/callbacks). */
	if (!at_ns_attach_info_fields_valid(flags, mask, ctx, recv,
					    xcomp, link))
		return false;
	if (!MmIsAddressValid((const void *)(uintptr_t)recv) ||
	    !MmIsAddressValid((const void *)(uintptr_t)xcomp) ||
	    !MmIsAddressValid((const void *)(uintptr_t)link))
		return false;
	if (ctx && !MmIsAddressValid((const void *)(uintptr_t)ctx))
		return false;
	out->user = 0;
	out->attach_info = ai;
	out->flags = flags;
	out->mask = mask;
	out->ctx = ctx;
	out->recv_cb = recv;
	out->xmit_complete_cb = xcomp;
	out->link_cb = link;
	return true;
}
// CNicUser is 0x58 bytes with NIC_ATTACH_INFO at +0x20.
static bool ns_parse_user(uint32_t p, NsUser *out)
{
	if (!ns_user_ptr_ok(p) ||
	    !MmIsAddressValid((const void *)(uintptr_t)p) ||
	    !MmIsAddressValid((const void *)(uintptr_t)(p + 0x54)))
		return false;
	if (!ns_parse_attach_info(p + 0x20, out))
		return false;
	out->user = p;
	return true;
}
static bool ns_user_revalidate(const NsUser *u);
static void ns_register_user(const NsUser *u)
{
	/* F5: duplicate re-register refreshes reg_ms (the real
	 * XNet user re-captured on every Attach must not stay
	 * "oldest"); full registry evicts revalidate-failed
	 * first, else oldest, by validated identity rechecked
	 * under lock (never by stale index); a new user while
	 * ACTIVE queues a LinkCb notify for that user only. */
	NsUser nu = *u;
	nu.reg_ms = g_ms;
	if (!ns_lock_acquire())
		return;
	for (uint32_t i = 0; i < ns_user_count; i++) {
		if ((u->user && ns_users[i].user == u->user) ||
		    ns_users[i].attach_info == u->attach_info) {
			ns_users[i] = nu;
			ns_users[i].reg_ms = at_ns_reg_refresh_ms(g_ms);
			ns_lock_release();
			return;
		}
	}
	if (ns_user_count >= NS_MAX_USERS) {
		NsUser snap[NS_MAX_USERS];
		uint32_t n = ns_user_count;
		for (uint32_t i = 0; i < n; i++)
			snap[i] = ns_users[i];
		ns_lock_release();
		uint32_t victim = 0;
		for (uint32_t i = 0; i < n; i++) {
			if (!ns_user_revalidate(&snap[i])) {
				victim = i;
				break;
			}
			if ((int32_t)(snap[i].reg_ms - snap[victim].reg_ms) < 0)
				victim = i;
		}
		if (!ns_lock_acquire())
			return;
		if (ns_user_count >= NS_MAX_USERS) {
			uint32_t at = NS_MAX_USERS;
			for (uint32_t i = 0; i < ns_user_count; i++)
				if (at_ns_user_identity_eq(
					snap[victim].user,
					snap[victim].attach_info,
					snap[victim].recv_cb,
					snap[victim].link_cb,
					snap[victim].xmit_complete_cb,
					ns_users[i].user,
					ns_users[i].attach_info,
					ns_users[i].recv_cb,
					ns_users[i].link_cb,
					ns_users[i].xmit_complete_cb))
					at = i;
			if (at >= NS_MAX_USERS) {
				/* Registry changed under us: never
				 * evict whoever now sits at the
				 * old index. */
				ns_user_evict_race++;
				ns_lock_release();
				return;
			}
			ns_users[at] = ns_users[--ns_user_count];
			ns_user_evicted++;
		}
	}
	if (ns_user_count < NS_MAX_USERS) {
		ns_users[ns_user_count++] = nu;
		if (g_netstack_active && g_link_active) {
			bool queued = false;
			for (uint32_t i = 0; i < ns_notify_pending_count; i++)
				if (ns_notify_pending_users[i] ==
				    nu.attach_info)
					queued = true;
			if (!queued &&
			    ns_notify_pending_count < NS_MAX_USERS)
				ns_notify_pending_users
					[ns_notify_pending_count++] =
						nu.attach_info;
		}
	}
	ns_lock_release();
}
static void ns_unregister_user(uint32_t p)
{
	if (!ns_lock_acquire())
		return;
	for (uint32_t i = 0; i < ns_user_count; i++) {
		if (ns_users[i].user == p || ns_users[i].attach_info == p) {
			ns_users[i] = ns_users[--ns_user_count];
			break;
		}
	}
	ns_lock_release();
}
static bool ns_user_still_registered(const NsUser *u)
{
	if (!ns_lock_acquire())
		return false;
	bool found = false;
	for (uint32_t i = 0; i < ns_user_count; i++)
		if (ns_users[i].attach_info == u->attach_info &&
		    ns_users[i].recv_cb == u->recv_cb &&
		    ns_users[i].link_cb == u->link_cb &&
		    ns_users[i].xmit_complete_cb == u->xmit_complete_cb)
			found = true;
	ns_lock_release();
	return found;
}
/* v5: revalidate live attach-info words against the registered
 * snapshot immediately before any callback batch. Stage C does
 * not install NicDetach, so this substitutes for detach
 * notification: a stale user (title exit / object reuse) fails
 * revalidation, is unregistered, and is never called. */
static bool ns_user_revalidate(const NsUser *u)
{
	NsUser live;
	if (!ns_parse_attach_info(u->attach_info, &live))
		return false;
	return live.flags == u->flags && live.mask == u->mask &&
		live.ctx == u->ctx && live.recv_cb == u->recv_cb &&
		live.xmit_complete_cb == u->xmit_complete_cb &&
		live.link_cb == u->link_cb;
}
static uint32_t ns_snapshot_users(NsUser *out)
{
	if (!ns_lock_acquire())
		return 0;
	uint32_t n = ns_user_count;
	for (uint32_t i = 0; i < n; i++)
		out[i] = ns_users[i];
	ns_lock_release();
	return n;
}
static bool ns_read_title_mac(void)
{
	if (!MmIsAddressValid((const void *)(uintptr_t)NS_G_NIC_EMAC) ||
	    !MmIsAddressValid((const void *)(uintptr_t)(NS_G_NIC_EMAC + 0x80)))
		return false;
	const uint8_t *m = (const uint8_t *)(uintptr_t)(NS_G_NIC_EMAC + 0x0C);
	if (!ns_mac_valid(m))
		return false;
	memcpy(ns_title_mac, m, 6);
	ns_title_mac_valid = true;
	return true;
}
static bool netstack_title_mac(uint8_t out[6])
{
	if (!ns_title_mac_valid)
		ns_read_title_mac();
	if (!ns_title_mac_valid)
		return false;
	memcpy(out, ns_title_mac, 6);
	return true;
}
// Walk existing CNicUser objects reachable from g_NicEmac. The list
// head offset inside CNicBase is not recorded in docs/netstack.md, so
// scan the object's first 0x84 bytes for pointers that validate as a
// CNicUser, then follow +0x00/+0x04 links (LIST_ENTRY guess), bounded
// and visited-checked. Plugin thread only; everything found is logged.
static void ns_walk_users(const char *why)
{
	/* v3: v2 walk (scan g_NicEmac+0..0x80 for CNicUser pointers)
	 * found 0 users on hardware while NicAttach count stayed 0
	 * (title attached before our delayed detours). Widen: dump
	 * 0x100 bytes, scan to 0xFC, follow each pointer one level
	 * (list head -> nodes, node -> attach info), log near-misses
	 * (mask word matches but callbacks do not validate) so the
	 * next log names the real layout instead of just "0 users". */
	if (!MmIsAddressValid((const void *)(uintptr_t)NS_G_NIC_EMAC) ||
	    !MmIsAddressValid((const void *)(uintptr_t)(NS_G_NIC_EMAC + 0xFC))) {
		aw_plugin_log("netstack: walk (%s) g_NicEmac not address-valid, skipping", why);
		return;
	}
	const uint32_t *base = (const uint32_t *)(uintptr_t)NS_G_NIC_EMAC;
	for (uint32_t row = 0; row < 8; row++)
		aw_plugin_log("netstack: walk (%s) g_NicEmac+%02X %08X %08X %08X %08X %08X %08X %08X %08X",
			why, (unsigned)(row * 0x20),
			(unsigned)base[row*8], (unsigned)base[row*8+1],
			(unsigned)base[row*8+2], (unsigned)base[row*8+3],
			(unsigned)base[row*8+4], (unsigned)base[row*8+5],
			(unsigned)base[row*8+6], (unsigned)base[row*8+7]);
	/* v5: dump the object g_NicEmac+0 points at (hw: 0x3A0C6B88,
	 * also NicXmit a0 — the presumed CNicUser the kernel-only
	 * pointer gate rejected in v2-v4) and scan it for attach
	 * info at any 4-byte offset, so one boot names the real
	 * layout even if +0x20 is wrong. Plugin thread only, every
	 * dereference MmIsAddressValid-checked, registration still
	 * requires the strict field validation. */
	{
		uint32_t obj = base[0];
		if (ns_user_ptr_ok(obj) &&
		    MmIsAddressValid((const void *)(uintptr_t)obj) &&
		    MmIsAddressValid((const void *)(uintptr_t)(obj + 0x5C))) {
			const uint32_t *w = (const uint32_t *)(uintptr_t)obj;
			for (uint32_t row = 0; row < 3; row++)
				aw_plugin_log("netstack: walk (%s) userobj 0x%08X+%02X %08X %08X %08X %08X %08X %08X %08X %08X",
					why, (unsigned)obj, (unsigned)(row * 0x20),
					(unsigned)w[row*8], (unsigned)w[row*8+1],
					(unsigned)w[row*8+2], (unsigned)w[row*8+3],
					(unsigned)w[row*8+4], (unsigned)w[row*8+5],
					(unsigned)w[row*8+6], (unsigned)w[row*8+7]);
			for (uint32_t off = 0; off <= 0x40; off += 4) {
				NsUser u;
				if (!ns_parse_attach_info(obj + off, &u))
					continue;
				u.user = obj;
				/* Register ONLY at the documented
				 * +0x20 layout. A pattern at any
				 * other offset is logged as layout
				 * evidence and NOT called through
				 * this boot. */
				uint32_t before = ns_user_count;
				if (off == 0x20)
					ns_register_user(&u);
				aw_plugin_log("netstack: v5 userobj attach-info at +0x%02X flags 0x%X mask 0x%X ctx 0x%08X recv 0x%08X xcomp 0x%08X link 0x%08X registered %u%s",
					(unsigned)off, (unsigned)u.flags,
					(unsigned)u.mask, (unsigned)u.ctx,
					(unsigned)u.recv_cb,
					(unsigned)u.xmit_complete_cb,
					(unsigned)u.link_cb,
					(unsigned)(ns_user_count > before),
					off == 0x20 ? "" : " (shifted layout: log only, not registering)");
				if (ns_user_count > before)
					ns_walk_found++;
			}
		} else {
			aw_plugin_log("netstack: walk (%s) userobj 0x%08X not dumpable (ptr/validity)",
				why, (unsigned)obj);
		}
	}
	uint32_t visited[64];
	uint32_t nvisited = 0;
	/* candidates: direct words + one deref level */
	uint32_t cand[256]; uint32_t ncand = 0;
	for (uint32_t off = 0; off <= 0xFC && ncand < 250; off += 4)
		cand[ncand++] = base[off / 4];
	uint32_t level1 = ncand;
	for (uint32_t i = 0; i < level1 && ncand < 250; i++) {
		uint32_t ptr = cand[i];
		if (!ns_user_ptr_ok(ptr) ||
		    !MmIsAddressValid((const void *)(uintptr_t)ptr) ||
		    !MmIsAddressValid((const void *)(uintptr_t)(ptr + 0x3C)))
			continue;
		const uint32_t *w = (const uint32_t *)(uintptr_t)ptr;
		for (uint32_t j = 0; j < 16 && ncand < 250; j++)
			cand[ncand++] = w[j];
	}
	for (uint32_t i = 0; i < ncand; i++) {
		uint32_t cur = cand[i];
		bool seen = false;
		for (uint32_t v = 0; v < nvisited; v++)
			if (visited[v] == cur) seen = true;
		if (seen || !ns_user_ptr_ok(cur))
			continue;
		NsUser u;
		if (ns_parse_user(cur, &u) || ns_parse_attach_info(cur, &u)) {
			/* v5: generic scan hits are diagnostics
			 * only, never registered/called. Trusted
			 * registration sources are the g_NicEmac
			 * list node (above), NicXmit a0 and
			 * NicAttach args (hook capture). */
			if (nvisited < 64) visited[nvisited++] = cur;
			aw_plugin_log("netstack: scan candidate 0x%08X user 0x%08X flags 0x%X mask 0x%X ctx 0x%08X recv 0x%08X xcomp 0x%08X link 0x%08X (not registering: scan source)",
				(unsigned)cur,
				(unsigned)u.user, (unsigned)u.flags, (unsigned)u.mask,
				(unsigned)u.ctx, (unsigned)u.recv_cb,
				(unsigned)u.xmit_complete_cb, (unsigned)u.link_cb);
			continue;
		}
		/* near-miss: mask word at +0x24 (user) or +0x04 (attach) */
		if (MmIsAddressValid((const void *)(uintptr_t)cur) &&
		    MmIsAddressValid((const void *)(uintptr_t)(cur + 0x38))) {
			const uint32_t *w = (const uint32_t *)(uintptr_t)cur;
			if (w[9] == 0x1Au || w[9] == 0x14u || w[1] == 0x1Au || w[1] == 0x14u) {
				if (nvisited < 64) visited[nvisited++] = cur;
				ns_walk_nearmiss++;
				aw_plugin_log("netstack: walk near-miss 0x%08X w0 %08X w1 %08X w2 %08X w3 %08X w4 %08X w5 %08X w6 %08X w7 %08X w8 %08X w9 %08X w10 %08X w11 %08X w12 %08X w13 %08X w14 %08X",
					(unsigned)cur,(unsigned)w[0],(unsigned)w[1],(unsigned)w[2],(unsigned)w[3],(unsigned)w[4],(unsigned)w[5],(unsigned)w[6],(unsigned)w[7],(unsigned)w[8],(unsigned)w[9],(unsigned)w[10],(unsigned)w[11],(unsigned)w[12],(unsigned)w[13],(unsigned)w[14]);
			}
		}
	}
	ns_crumb(NS_CRUMB_WALK, (uint16_t)ns_user_count);
	aw_plugin_log("netstack: walk done, %u user(s) registered (found %u near-miss %u cand %u)",
		(unsigned)ns_user_count, (unsigned)ns_walk_found,
		(unsigned)ns_walk_nearmiss, (unsigned)ncand);
}
static void ns_notify_link(bool active)
{
	if (!g_netstack_active) {
		aw_plugin_log("netstack: v2 link %s NOT notified (not activated yet)",
			active ? "ACTIVE" : "inactive");
		return;
	}
	NsUser users[NS_MAX_USERS];
	uint32_t n = ns_snapshot_users(users);
	uint32_t called = 0;
	for (uint32_t i = 0; i < n; i++) {
		if (!at_ns_code_ptr_plausible(users[i].link_cb) ||
		    !ns_user_still_registered(&users[i]))
			continue;
		if (!ns_user_revalidate(&users[i])) {
			ns_rx_revalidate_fail++;
			aw_plugin_log("netstack: v5 LinkCb revalidate FAIL user 0x%08X attach 0x%08X, unregistering, not calling",
				(unsigned)users[i].user,
				(unsigned)users[i].attach_info);
			ns_unregister_user(users[i].attach_info);
			continue;
		}
		aw_plugin_log("netstack: v2 calling LinkCb user 0x%08X ctx 0x%08X cb 0x%08X active %u",
			(unsigned)users[i].user,(unsigned)users[i].ctx,
			(unsigned)users[i].link_cb,(unsigned)active);
		ns_crumb(NS_CRUMB_LINK_NOTIFY, (uint16_t)i);
		if (!ns_user_still_registered(&users[i]) ||
		    !ns_user_revalidate(&users[i]))
			continue;
		ns_cb_calls++;
		called++;
		typedef void (*LinkCb)(uint32_t, uint32_t, uint32_t);
		((LinkCb)(uintptr_t)users[i].link_cb)(users[i].ctx, NS_IFACE,
			active ? 1u : 0u);
	}
	if (called)
		ns_link_notified = active;
	aw_plugin_log("netstack: link %s notified to %u/%u user(s)",
		active ? "ACTIVE" : "inactive", (unsigned)called, (unsigned)n);
}
/* F5: late-register notify goes to the new user only, never
 * re-notifies every live user (re-DHCP churn). */
static void ns_notify_link_one(uint32_t attach_info, bool active)
{
	NsUser users[NS_MAX_USERS];
	uint32_t n = ns_snapshot_users(users);
	for (uint32_t i = 0; i < n; i++) {
		if (users[i].attach_info != attach_info)
			continue;
		if (!at_ns_code_ptr_plausible(users[i].link_cb) ||
		    !ns_user_still_registered(&users[i]) ||
		    !ns_user_revalidate(&users[i])) {
			ns_rx_revalidate_fail++;
			ns_unregister_user(users[i].attach_info);
			return;
		}
		aw_plugin_log("netstack: v7.3 LinkCb notify new user only 0x%08X active %u",
			      (unsigned)users[i].user, (unsigned)active);
		ns_cb_calls++;
		typedef void (*LinkCb)(uint32_t, uint32_t, uint32_t);
		((LinkCb)(uintptr_t)users[i].link_cb)(users[i].ctx,
						      NS_IFACE,
						      active ? 1u : 0u);
		ns_link_notified = active;
		return;
	}
}
// Link goes ACTIVE only after Stage C activation (detours + phone
// link gate); XNet then runs its own DHCP over iface 8 while the
// plugin lease record is kept for diagnostics/fallback (plugin
// DHCP renew + ARP responder park while active, see session loop).
// Every link-up transition re-arms the 120 s auto-revert window.
static void netstack_set_link(bool active)
{
	if (!active)
		ns_activation_failed = false; /* retry next session */
	if (!g_netstack_active && active) {
		g_link_active = false; /* v45: no ACTIVE before stage C activation */
		aw_plugin_log("netstack: v2 link-up deferred until stage C activation");
		return;
	}
	if (g_link_active == active && ns_link_notified == active)
		return;
	g_link_active = active;
	if (active) {
		ns_read_title_mac();
		ns_walk_users("link up");
	}
	ns_notify_link(active);
	if (active && g_ns_stage == 3 && !ns_reverted) {
		ns_activated_tick = ns_tick_ms();
		ns_force_check_tick = ns_activated_tick;
		ns_verified_inbound = false;
		ns_inbound_seen = false;
		ns_revert_extended = false;
		ns_revert_released = false;
		ns_ext_snap_tx = ns_tx_data_sent;
		ns_ext_snap_rx = ns_rx_data_delivered_shell;
		ns_force_revert = aw_file_exists("anytether_force_revert.txt");
		aw_plugin_log("netstack: v2 stage C auto-revert armed at link-up: %u ms to verified forwarding, force_revert %u",
			(unsigned)AT_NS_STAGE_C_REVERT_MS,
			(unsigned)ns_force_revert);
	}
	netstack_log_status(active ? "link up" : "link down");
}

/* v5 revert teardown (plugin thread only). v4 revert flipped
 * three booleans and left the XAM UsbEnet claim set forever
 * (claimed=1, flags 0xB in every post-revert periodic; GetLink
 * a0 stayed 0xB), so XNet kept believing a USB NIC existed.
 * Order: latch reverted first, notify link down while still
 * active, hooks pass-through, flush queued TX copies, then
 * unclaim exactly the bit we set (restoring its pre-claim
 * value, preserving any other bits). Log line snapshots hook
 * counts so the next periodic proves recovery (GetLink a0
 * back to 0x3, NicXmit count rising again on FTP attempts). */
static void netstack_teardown_revert(void)
{
	ns_reverted = true; /* latch: no reactivation this boot */
	uint32_t users = ns_user_count;
	netstack_set_link(false); /* notify down while still active */
	g_netstack_active = false;
	g_link_active = false;
	ns_link_notified = false;
	ns_activation_failed = true;
	uint32_t flushed = 0, ready = 0;
	for (int round = 0; round < 4; round++)
	for (int i = 0; i < NS_TX_SLOTS; i++)
		if (__sync_bool_compare_and_swap(&ns_tx[i].state, 2, 0)) {
			flushed++; ns_tx_flushed++;
		}
	for (int i = 0; i < NS_TX_SLOTS; i++)
		if (ns_tx[i].state == 1 || ns_tx[i].state == 2) ready++;
	ns_nat.cfg.title_phone_ip = 0;
	ns_nat.dhcp_tentative_ip = 0;
	ns_flush_requested = false;
	uint32_t xam_before = 0xFFFFFFFFu, xam_after = 0xFFFFFFFFu;
	if (MmIsAddressValid((const void *)(uintptr_t)NS_XAM_NIC_FLAGS)) {
		volatile uint32_t *flags =
			(volatile uint32_t *)(uintptr_t)NS_XAM_NIC_FLAGS;
		xam_before = *flags;
		if (ns_interface_claimed) {
			bool ok = false;
			uint32_t want = at_ns_xam_unclaim(xam_before, &ok);
			if (ok) {
				/* Restore only bit 3 to its
				 * pre-claim value. */
				want = (want & ~0x08u) |
					(ns_xam_flags_before & 0x08u);
				*flags = want;
				ns_interface_claimed = false;
			} else {
				aw_plugin_log("netstack: v5 teardown XAM word 0x%08X not interface bits, NOT unclaiming",
					(unsigned)xam_before);
			}
		}
		xam_after = *flags;
	}
	/* v6: if ARP proxy flipped title gateway cache to own_mac,
	 * restore it to learned router MAC so Ethernet internet works
	 * immediately after teardown/replug. */
	if (ns_nat.tx_arp_proxy && ns_nat.cfg.title_gw &&
	    ns_nat.cfg.title_gw_mac_known && ns_title_mac_valid) {
		uint8_t arp[60];
		memset(arp, 0, sizeof arp);
		memcpy(arp, ns_title_mac, 6);
		memcpy(arp + 6, ns_nat.cfg.title_gw_mac, 6);
		arp[12] = 0x08; arp[13] = 0x06; arp[15] = 1;
		arp[16] = 0x08; arp[18] = 6; arp[19] = 4; arp[21] = 2;
		memcpy(arp + 22, ns_nat.cfg.title_gw_mac, 6);
		arp[28] = (uint8_t)(ns_nat.cfg.title_gw >> 24);
		arp[29] = (uint8_t)(ns_nat.cfg.title_gw >> 16);
		arp[30] = (uint8_t)(ns_nat.cfg.title_gw >> 8);
		arp[31] = (uint8_t)ns_nat.cfg.title_gw;
		memcpy(arp + 32, ns_title_mac, 6);
		arp[38] = (uint8_t)(ns_nat.cfg.title_ip >> 24);
		arp[39] = (uint8_t)(ns_nat.cfg.title_ip >> 16);
		arp[40] = (uint8_t)(ns_nat.cfg.title_ip >> 8);
		arp[41] = (uint8_t)ns_nat.cfg.title_ip;
		uint32_t d = ns_deliver_to_users(arp, sizeof arp);
		aw_plugin_log("netstack: v6 teardown ARP cache restore delivered %u", (unsigned)d);
	} else if (ns_nat.tx_arp_proxy) {
		aw_plugin_log("netstack: v7 arp_restore_skipped_no_gw_mac proxy %u gw_known %u (link-cycle/re-ARP needed)",
			      (unsigned)ns_nat.tx_arp_proxy,
			      (unsigned)ns_nat.cfg.title_gw_mac_known);
	}
	if (ns_nat.tx_arp_proxy && ns_nat.cfg.title_dns &&
	    ns_nat.cfg.title_dns != ns_nat.cfg.title_gw &&
	    ns_nat.cfg.title_gw_mac_known && ns_title_mac_valid) {
		uint8_t arp[60]; memset(arp, 0, sizeof arp);
		memcpy(arp, ns_title_mac, 6);
		memcpy(arp + 6, ns_nat.cfg.title_gw_mac, 6);
		arp[12]=0x08; arp[13]=0x06; arp[15]=1; arp[16]=0x08;
		arp[18]=6; arp[19]=4; arp[21]=2;
		memcpy(arp + 22, ns_nat.cfg.title_gw_mac, 6);
		arp[28]=(uint8_t)(ns_nat.cfg.title_dns>>24);
		arp[29]=(uint8_t)(ns_nat.cfg.title_dns>>16);
		arp[30]=(uint8_t)(ns_nat.cfg.title_dns>>8);
		arp[31]=(uint8_t)ns_nat.cfg.title_dns;
		memcpy(arp + 32, ns_title_mac, 6);
		arp[38]=(uint8_t)(ns_nat.cfg.title_ip>>24);
		arp[39]=(uint8_t)(ns_nat.cfg.title_ip>>16);
		arp[40]=(uint8_t)(ns_nat.cfg.title_ip>>8);
		arp[41]=(uint8_t)ns_nat.cfg.title_ip;
		aw_plugin_log("netstack: v7.1 teardown DNS ARP restore delivered %u",
			      (unsigned)ns_deliver_to_users(arp, sizeof arp));
	}
	memset(ns_nat.map, 0, sizeof ns_nat.map);
	ns_teardown_count++;
	aw_plugin_log("netstack: v5 stage C teardown: notify users %u active 0 xam 0x%08X->0x%08X claimed %u tx_flushed %u slots_ready %u xmit_count %u getlink_count %u not_forwarded_no_user %u",
		(unsigned)users, (unsigned)xam_before,
		(unsigned)xam_after, (unsigned)ns_interface_claimed,
		(unsigned)flushed, (unsigned)ready,
		(unsigned)ns_hooks[NS_H_XMIT].count,
		(unsigned)ns_hooks[NS_H_GETLINK].count,
		(unsigned)ns_tx_not_forwarded_no_user);
	breadcrumb_ex("netstack stage C teardown complete", true);
}

/* v2 Stage B test window (plugin thread only, from netstack_poll).
 * Arms once per boot when delayed detours are installed AND the
 * phone link gate is ready (DHCP lease + gateway MAC + ping reply,
 * either order). Own RNDIS MAC, Ethernet carrying, pass-through
 * hooks, no XAM claim/activation/RX delivery. Every 10 s: ping the
 * phone gateway (own MAC), report mirror/TX/RX/hook/Ethernet
 * counters to log + anytether_mirror.txt. Auto-disarms after
 * AT_NS_STAGEB_WINDOW_MS; hooks stay pass-through after that. */
/* F4 phone freshness: ping reply <=30 s + unexpired ACK lease.
 * Tethering-off with USB plugged goes stale <=30 s (periodic
 * gateway ping in the session heartbeat keeps this honest). */
static bool ns_phone_fresh_now(void)
{
	return at_ns_phone_fresh(device_present, conn_ip, dhcp_state,
				 gw_mac_known, ping_seen, ping_last_ms,
				 dhcp_ack_seen, dhcp_ack_ms,
				 dhcp_lease_s, g_ms);
}
/* Strong Ethernet-out evidence (probe/title-phone/gate, all
 * freshness-bounded). Single source for revert release,
 * verified credit, and Flow B; never derived from itself. */
static bool ns_release_evidence_now(void)
{
	return at_ns_revert_clock_release(
		ns_eth_down_seen && !ns_eth_up,
		at_nat_title_phone_fresh(&ns_nat, g_ms),
		at_nat_gate_fresh(&ns_nat, g_ms));
}
/* R4/F4 combined Flow B evidence from fresh facts only:
 * recent LAN frame (<=60 s) blocks synthesis; an old LAN
 * frame ever no longer blocks a blind-probe pull forever. */
static bool ns_flowb_wired_now(void)
{
	return at_ns_flowb_wired(g_netstack_active && g_link_active,
				 ns_phone_fresh_now(),
				 ns_eth_down_seen && !ns_eth_up,
				 at_nat_title_phone_fresh(&ns_nat, g_ms),
				 at_nat_gate_fresh(&ns_nat, g_ms),
				 at_nat_lan_recent(&ns_nat, g_ms,
						   AT_NS_LAN_RECENT_MS));
}
static void ns_stageb_report(const char *why)
{
	aw_plugin_log("netstack: v2 mirror seen %u queued %u skip arp %u dhcp %u notworthy %u no-frame %u queue %u capped %u deref scanned %u found %u titleMACvalid %u",
		(unsigned)ns_mirror_seen,(unsigned)ns_stageb_mirror_queued,(unsigned)ns_mirror_skip_arp,(unsigned)ns_mirror_skip_dhcp,(unsigned)ns_mirror_skip_notworthy,(unsigned)ns_mirror_skip_no_frame,(unsigned)ns_mirror_skip_queue,(unsigned)ns_stageb_mirror_capped,(unsigned)ns_mirror_deref_scanned,(unsigned)ns_mirror_deref_found,(unsigned)ns_title_mac_valid);
	aw_plugin_log("netstack: v2 stage B xmit last_args %08X %08X %08X %08X %08X %08X %08X %08X ret %08X",
		(unsigned)ns_hooks[NS_H_XMIT].last_args[0],(unsigned)ns_hooks[NS_H_XMIT].last_args[1],(unsigned)ns_hooks[NS_H_XMIT].last_args[2],(unsigned)ns_hooks[NS_H_XMIT].last_args[3],(unsigned)ns_hooks[NS_H_XMIT].last_args[4],(unsigned)ns_hooks[NS_H_XMIT].last_args[5],(unsigned)ns_hooks[NS_H_XMIT].last_args[6],(unsigned)ns_hooks[NS_H_XMIT].last_args[7],(unsigned)ns_hooks[NS_H_XMIT].last_ret);
	{
		char mbuf[640];
		int mn = aw_snprintf(mbuf, sizeof mbuf,
			"v2 mirror t_ms=%u seen=%u queued=%u capped=%u skip_arp=%u skip_dhcp=%u skip_notworthy=%u skip_no_frame=%u skip_queue=%u deref_scanned=%u deref_found=%u tx_sent=%u tx_failed=%u tx_dropped=%u ping_sent=%u ping_replies=%u eth_xmit=%u eth_ret_nonzero=%u title_mac_valid=%u rx_frames_delta=%u arp_req_delta=%u xmit_args=%08X,%08X,%08X,%08X,%08X,%08X,%08X,%08X\n",
			(unsigned)(g_ms - ns_stageb_start_ms),
			(unsigned)ns_mirror_seen,(unsigned)ns_stageb_mirror_queued,(unsigned)ns_stageb_mirror_capped,
			(unsigned)ns_mirror_skip_arp,(unsigned)ns_mirror_skip_dhcp,(unsigned)ns_mirror_skip_notworthy,
			(unsigned)ns_mirror_skip_no_frame,(unsigned)ns_mirror_skip_queue,
			(unsigned)ns_mirror_deref_scanned,(unsigned)ns_mirror_deref_found,
			(unsigned)ns_tx_sent,(unsigned)ns_tx_failed,(unsigned)ns_tx_dropped,
			(unsigned)ns_stageb_ping_sent,
			(unsigned)(ping_replies - ns_stageb_snap_ping_replies),
			(unsigned)ns_stageb_eth_xmit,(unsigned)ns_stageb_eth_ret_nonzero,
			(unsigned)ns_title_mac_valid,
			(unsigned)(rx_frames - ns_stageb_snap_rx_frames),
			(unsigned)(arp_req_seen - ns_stageb_snap_arp_seen),
			(unsigned)ns_hooks[NS_H_XMIT].last_args[0],(unsigned)ns_hooks[NS_H_XMIT].last_args[1],(unsigned)ns_hooks[NS_H_XMIT].last_args[2],(unsigned)ns_hooks[NS_H_XMIT].last_args[3],(unsigned)ns_hooks[NS_H_XMIT].last_args[4],(unsigned)ns_hooks[NS_H_XMIT].last_args[5],(unsigned)ns_hooks[NS_H_XMIT].last_args[6],(unsigned)ns_hooks[NS_H_XMIT].last_args[7]);
		if (mn > 0) {
			if (mn >= (int)sizeof mbuf) mn = (int)sizeof mbuf - 1;
			aw_write_file_home_once("anytether_mirror.txt", mbuf, (uint32_t)mn);
		}
	}
	aw_plugin_log("netstack: v2 stage B %s t+%u ms mirror queued %u capped %u tx sent %u failed %u dropped %u phone-rx frames-delta %u arp-req-delta %u ping sent %u replies %u rx-delivered %u ethernet xmit-passthrough %u ret-nonzero %u active %u claimed %u",
		why, (unsigned)(g_ms - ns_stageb_start_ms),
		(unsigned)ns_stageb_mirror_queued,
		(unsigned)ns_stageb_mirror_capped,
		(unsigned)ns_tx_sent, (unsigned)ns_tx_failed,
		(unsigned)ns_tx_dropped,
		(unsigned)(rx_frames - ns_stageb_snap_rx_frames),
		(unsigned)(arp_req_seen - ns_stageb_snap_arp_seen),
		(unsigned)ns_stageb_ping_sent,
		(unsigned)(ping_replies - ns_stageb_snap_ping_replies),
		(unsigned)ns_rx_delivered,
		(unsigned)ns_stageb_eth_xmit,
		(unsigned)ns_stageb_eth_ret_nonzero,
		(unsigned)g_netstack_active,
		(unsigned)ns_interface_claimed);
	for (int i = 0; i < NS_H_COUNT; i++)
		aw_plugin_log("netstack: v2 stage B hook %s count %u delta %u installed %u",
			ns_names[i], (unsigned)ns_hooks[i].count,
			(unsigned)(ns_hooks[i].count - ns_stageb_snap_hook[i]),
			(unsigned)ns_hooks[i].installed);
}
static void ns_stageb_poll(void)
{
	if (!ns_stageb_armed) {
		if (ns_stageb_done || ns_stagea_state != 3 ||
		    !ns_phone_fresh_now())
			return;
		for (int i = 0; i < NS_H_COUNT; i++)
			ns_stageb_snap_hook[i] = ns_hooks[i].count;
		ns_stageb_snap_rx_frames = rx_frames;
		ns_stageb_snap_ping_replies = ping_replies;
		ns_stageb_snap_arp_seen = arp_req_seen;
		ns_stageb_start_ms = g_ms;
		ns_stageb_last_report_ms = g_ms;
		ns_stageb_ping_sent = 0;
		ns_stageb_ping_seq = 0;
		ns_read_title_mac();
		ns_stageb_armed = true;
		char ips[16], gws[16];
		ip_str(conn_ip, ips);
		ip_str(dhcp_gateway, gws);
		aw_plugin_log("netstack: v2 stage B ARMED %u ms mirror window (cap %u ICMP only, never ARP/DHCP), Ethernet carrying, pass-through hooks, no XAM claim/activation, own MAC %02X:%02X:%02X:%02X:%02X:%02X title MAC %02X:%02X:%02X:%02X:%02X:%02X ip %s gateway %s gw-known %u",
			(unsigned)AT_NS_STAGEB_WINDOW_MS,
			(unsigned)AT_NS_STAGEB_MIRROR_CAP,
			our_mac[0], our_mac[1], our_mac[2],
			our_mac[3], our_mac[4], our_mac[5],
			ns_title_mac[0], ns_title_mac[1], ns_title_mac[2],
			ns_title_mac[3], ns_title_mac[4], ns_title_mac[5],
			ips, gws, (unsigned)gw_mac_known);
		breadcrumb_ex("netstack stage B mirror armed", true);
		return;
	}
	if (!device_present || !ns_phone_fresh_now() ||
	    !at_ns_stageb_window_open(ns_stageb_start_ms, g_ms)) {
		ns_stageb_armed = false;
		ns_stageb_done = true;
		ns_stageb_report("FINAL (window closed)");
		breadcrumb_ex("netstack stage B mirror done", true);
		return;
	}
	if (g_ms - ns_stageb_last_report_ms < 10000u)
		return;
	ns_stageb_last_report_ms = g_ms;
	/* Plugin ping to the phone gateway with own RNDIS MAC. The
	 * phone answers ARP (proven v1), so no BSSID-style fallback. */
	if (dhcp_gateway && gw_mac_known) {
		uint8_t frame[64];
		uint32_t n = eth_build_icmp_echo(frame, sizeof frame,
			our_mac, gw_mac, conn_ip, dhcp_gateway, ping_id,
			(uint16_t)++ns_stageb_ping_seq);
		if (n && tx_eth(frame, n))
			ns_stageb_ping_sent++;
		aw_plugin_log("netstack: v2 stage B ping gateway seq %u sent %u replies %u own MAC %02X:%02X:%02X:%02X:%02X:%02X",
			(unsigned)ns_stageb_ping_seq,
			(unsigned)ns_stageb_ping_sent,
			(unsigned)(ping_replies - ns_stageb_snap_ping_replies),
			our_mac[0], our_mac[1], our_mac[2],
			our_mac[3], our_mac[4], our_mac[5]);
	} else {
		aw_plugin_log("netstack: v2 stage B ping skipped gateway-known %u (ARP no reply?)",
			(unsigned)gw_mac_known);
		if (dhcp_gateway && conn_ip) {
			uint8_t frame[64];
			uint32_t n = eth_build_arp_request(frame,
				sizeof frame, our_mac, conn_ip, dhcp_gateway);
			if (n)
				tx_eth(frame, n);
		}
	}
	ns_stageb_report("periodic");
}

static void netstack_poll(void)
{
	ns_risky_poll(); /* Gate1: 60 s stable clears marker/strikes */
	/* Link gate latch: CONNECTED lease + gateway MAC + ping reply.
	 * Derived every poll so no session path can strand Stage B/C. */
	bool ready = ns_phone_fresh_now();
	if (ready) {
		ns_link_not_ready_since = 0;
		if (!g_ns_link_ready) {
			g_ns_link_ready = true;
			ns_reset_log_caps();
			aw_plugin_log("netstack: v2 link gate ready (stage %u, DHCP lease + gateway MAC + ping ok)", (unsigned)g_ns_stage);
		}
	} else if (g_ns_link_ready) {
		if (!ns_link_not_ready_since)
			ns_link_not_ready_since = g_ms ? g_ms : 1;
		if (!device_present ||
		    g_ms - ns_link_not_ready_since >= 30000u)
			g_ns_link_ready = false;
	}
	if (g_ms - ns_log_caps_reset_ms >= 60000u)
		ns_reset_log_caps(); /* R2 per-minute */
	if (g_ns_stage == 2) { /* Stage B: mirror/ping, pass-through */
		ns_stageb_poll();
		if (ns_stagea_state == 3 &&
		    g_ms - ns_last_status_log_ms >= 10000) {
			if (g_ms - ns_walk_last_ms >= 60000u) { ns_walk_last_ms = g_ms; ns_walk_users("stage B periodic"); }
			netstack_log_status("stage B periodic");
		}
		return;
	}
	if (g_ns_stage == 1) { /* Stage A: counts/users/XAM, no behaviour */
		if (ns_stagea_state == 3 &&
		    g_ms - ns_last_status_log_ms >= 10000) {
			if (g_ms - ns_walk_last_ms >= 60000u) { ns_walk_last_ms = g_ms; ns_walk_users("stage A periodic"); }
			netstack_log_status("stage A periodic");
		}
		return;
	}
	if (g_ns_stage != 3)
		return;
	/* v6 wired-link transition tracking. Original GetLinkState
	 * answer (recorded in hook before merge): hw ret 0x0001000B
	 * cable-in = link bit 0x10000 + interface mask 0xB (Emac bit0).
	 * Candidate down = Emac bit or link bit clear. Debounce 2 s.
	 * Pull (up->down) while ACTIVE: link cycle down->up to force
	 * XNet IP/DHCP edge + NAT/ARP/DHCP identity paths take over.
	 * Replug (down->up) while ACTIVE: full teardown so Emac stack
	 * re-DHCPs and FTP recovers without reboot (v5 replug left
	 * claim+merge persisting, FTP dead). */
	/* v6r GetLinkState shape probe: forensics showed mask-query
	 * original ret constant 0x0001000B across pull/replug (low
	 * bits = interfaces present, not link state), so wired
	 * detection from that ret alone may never fire. Probe exact
	 * interface shapes from plugin thread every 10 s, log rets,
	 * baseline at first probe; a0=1 (Emac) ret link-bit change
	 * vs baseline is the candidate transition signal. */
	if (ns_hooks[NS_H_GETLINK].installed &&
	    g_ms - ns_getlink_probe_last_ms >= 10000u) {
		static const uint32_t shapes[5] = { 1, 2, 3, 8, 11 };
		uint32_t rets[5];
		ns_getlink_probe_last_ms = g_ms;
		for (int i = 0; i < 5; i++)
			rets[i] = ns_call_original(NS_H_GETLINK, shapes[i],
				0, 0, 0, 0, 0, 0, 0);
		aw_plugin_log("netstack: v6 getlink probe a0=1 ret 0x%08X a0=2 ret 0x%08X a0=3 ret 0x%08X a0=8 ret 0x%08X a0=11 ret 0x%08X eth_up %u",
			(unsigned)rets[0], (unsigned)rets[1],
			(unsigned)rets[2], (unsigned)rets[3],
			(unsigned)rets[4], (unsigned)ns_eth_up);
		if (!ns_getlink_probe_baselined) {
			memcpy(ns_getlink_probe_baseline, rets, sizeof rets);
			ns_getlink_probe_baselined = true;
		}
		ns_probe_ret = (rets[0] & 0x00010000u) ?
			0x0001000Bu : 0x0000000Au;
		ns_probe_valid = true; /* R4 incl. first sample */
	}
	{
		/* v7: transition logic reads ONLY latched probe state.
		 * Hook writes ns_getlink_orig_ret (diagnostic) every
		 * title call and previously reset the debounce. */
		uint32_t orig = ns_probe_valid ? ns_probe_ret : 0;
		bool cand_up = (orig & 0x00010000u) && (orig & 1u);
		if (orig && cand_up != ns_eth_candidate_up) {
			ns_eth_candidate_up = cand_up;
			ns_eth_candidate_since_ms = g_ms;
		}
		if (orig && cand_up != ns_eth_up &&
		    g_ms - ns_eth_candidate_since_ms >= 2000u) {
			ns_eth_up = cand_up;
			ns_eth_transitions++;
			ns_reset_log_caps();
			aw_plugin_log("netstack: v6 wired Ethernet %s (getlink_orig 0x%08X transitions %u active %u)",
				cand_up ? "UP" : "DOWN", (unsigned)orig,
				(unsigned)ns_eth_transitions,
				(unsigned)g_netstack_active);
			breadcrumb_ex(cand_up ? "netstack wired Ethernet up" :
					"netstack wired Ethernet down", true);
			if (!cand_up) {
				ns_eth_down_seen = true;
				ns_eth_down_since_ms = g_ms;
				if (g_netstack_active && g_link_active &&
				    !ns_reverted) {
					aw_plugin_log("netstack: v6 pull detected, link cycle down then up in 2 s (force XNet DHCP edge, NAT identity active)");
					netstack_set_link(false);
					ns_link_cycle_up_at_ms = g_ms + 2000u;
				}
			} else {
				/* F1 replug evidence: gate/title-phone
				 * bypass closes at once, verified
				 * credit resets; no router race or
				 * ARP re-poison while teardown runs. */
				at_nat_gate_close_eth_up(&ns_nat, g_ms);
				ns_verified_inbound = false;
				ns_inbound_seen = false;
				ns_revert_released = false;
				ns_ext_snap_tx = ns_tx_data_sent;
				ns_ext_snap_rx = ns_rx_data_delivered_shell;
				if (ns_eth_down_seen &&
				    g_ms - ns_eth_down_since_ms >= 5000u &&
				    g_netstack_active && !ns_reverted) {
					aw_plugin_log("netstack: v6 replug detected, teardown for Ethernet/FTP recovery");
					ns_link_cycle_up_at_ms = 0;
					netstack_teardown_revert();
					netstack_log_status("v6 replug teardown");
					return;
				}
			}
		}
		if (ns_link_cycle_up_at_ms &&
		    (int32_t)(g_ms - ns_link_cycle_up_at_ms) >= 0) {
			ns_link_cycle_up_at_ms = 0;
			if (g_netstack_active && !ns_reverted &&
			    g_ns_link_ready) {
				aw_plugin_log("netstack: v6 link cycle up (NAT identity, DHCP answer armed wired-down)");
				netstack_set_link(true);
			}
		}
	}
	/* v7.1 title switch: unregister stale users */
	if (ns_title_handle && MmIsAddressValid((const void *)ns_title_handle)) {
		HANDLE cur_title = *ns_title_handle;
		if (ns_title_seen_handle && cur_title &&
		    cur_title != ns_title_seen_handle && ns_user_count) {
			aw_plugin_log("netstack: v7.1 title switch, unregistering %u stale user(s)",
				      (unsigned)ns_user_count);
			if (ns_lock_acquire()) {
				ns_user_count = 0;
				ns_lock_release();
			}
			ns_link_notified = false;
			ns_verified_inbound = false;
			ns_inbound_seen = false;
			ns_revert_released = false;
			ns_notify_pending_count = 0;
			ns_title_mac_valid = false;
			ns_read_title_mac();
		}
		if (cur_title)
			ns_title_seen_handle = cur_title;
	}
	at_nat_expire(&ns_nat, g_ms);
	/* F2 single-send fallback: suppressed DISCOVER with no
	 * repeat/LAN answer for 8 s -> identity answer (known
	 * LAN identity) or bridged DISCOVER (no identity). */
	if (g_netstack_active && g_link_active && !ns_reverted) {
		static uint8_t fb_reply[NS_FRAME_MAX];
		uint32_t fb_len = 0;
		uint32_t fb_act = at_nat_poll(&ns_nat, g_ms,
			ns_eth_down_seen && !ns_eth_up,
			fb_reply, sizeof fb_reply, &fb_len);
		if (fb_act == AT_NAT_TX_REPLY_TO_TITLE && fb_len) {
			uint32_t d = ns_deliver_to_users(fb_reply, fb_len);
			aw_plugin_log("netstack: v7.3 single-DISCOVER fallback identity delivered %u starved %u",
				      (unsigned)d,
				      (unsigned)ns_nat.tx_dhcp_starved);
		} else if (fb_act == AT_NAT_TX_FORWARD && fb_len) {
			bool ok = tx_eth(fb_reply, fb_len);
			if (!ok)
				at_nat_tx_failed(&ns_nat);
			aw_plugin_log("netstack: v7.3 single-DISCOVER fallback bridge tx %u starved %u",
				      (unsigned)ok,
				      (unsigned)ns_nat.tx_dhcp_starved);
		}
	}
	/* Stage C auto-revert: 120 s after activation/link-up with no
	 * verified forwarding (relevant inbound delivered to XNet AND
	 * a later outbound XNet frame forwarded; see rx_deliver /
	 * tx_drain) -> pass-through, link down, replugging Ethernet
	 * resumes the built-in NIC, no power cycle. Force flag
	 * rechecked every 5 s so the revert is testable with Ethernet
	 * connected. Behind the phone NAT, verification is the
	 * outbound-initiated DHCP/ARP exchange, not LAN reachability. */
	if (g_netstack_active && g_link_active && !ns_reverted) {
		uint32_t now_tick = ns_tick_ms();
		/* v7: revert clock does not run Ethernet-in (verified
		 * forwarding is structurally impossible there; v6 pull
		 * may have happened after silent auto-revert). Force
		 * file keeps staged test reverting on schedule. Clock
		 * effectively starts at detected pull. If pull
		 * detection is blind, extension on NAT traffic and
		 * verified disarm still protect a working pull. */
		{
			bool release = ns_release_evidence_now();
			if (at_ns_release_rising(ns_revert_released,
						 release) ||
			    (ns_revert_released && !release)) {
				/* F3: extension snapshots reset at
				 * release (Ethernet-in DNS data
				 * pre-pull cannot credit extension);
				 * verified/inbound reset on release
				 * falling/link transition. Credit
				 * itself is release-gated in rx/tx,
				 * so rising must not wipe same-batch
				 * legitimate post-pull credit. */
				if (!release) {
					ns_verified_inbound = false;
					ns_inbound_seen = false;
				}
				ns_revert_extended = false;
				ns_ext_snap_tx = ns_tx_data_sent;
				ns_ext_snap_rx = ns_rx_data_delivered_shell;
				if (release)
					ns_activated_tick = now_tick;
				aw_plugin_log("netstack: v7.3 revert-clock release %u, verified/extension reset",
					      (unsigned)release);
			}
			ns_revert_released = release;
			if (!release && !ns_force_revert &&
			    !ns_verified_inbound)
				ns_activated_tick = now_tick; /* hold */
		}
		if (now_tick - ns_force_check_tick >= 5000u) {
			ns_force_check_tick = now_tick;
			ns_force_revert = aw_file_exists("anytether_force_revert.txt");
			if (ns_force_revert && ns_verified_inbound) {
				ns_verified_inbound = false;
				ns_inbound_seen = false;
				aw_plugin_log("netstack: v2 anytether_force_revert.txt present, verified forwarding cleared (force-fail revert test)");
			}
		}
		if (at_ns_revert_due(ns_activated_tick, now_tick,
				     ns_verified_inbound && !ns_force_revert) &&
		    !ns_force_revert && !ns_revert_extended &&
		    at_ns_extension_credit(ns_ext_snap_tx,
					   ns_tx_data_sent,
					   ns_ext_snap_rx,
					   ns_rx_data_delivered_shell)) {
			/* R9 data only */
			/* v7: real NAT/DHCP traffic but not yet verified
			 * (e.g. DNS out, reply pending) — one 120 s
			 * extension instead of reverting mid-test. Force
			 * file still reverts on schedule. */
			ns_revert_extended = true;
			ns_activated_tick = now_tick;
			aw_plugin_log("netstack: v7 auto-revert extended 120 s (tx_nat %u dhcp_fwd %u rx_dhcp %u)",
				      (unsigned)ns_nat.tx_nat_forwarded,
				      (unsigned)ns_nat.tx_dhcp_forwarded,
				      (unsigned)ns_nat.rx_dhcp_delivered);
		} else if (at_ns_revert_due(ns_activated_tick, now_tick,
				     ns_verified_inbound && !ns_force_revert)) {
			aw_plugin_log("netstack: v2 stage C AUTO-REVERT: no verified forwarding within %u ms of activation/link-up (inbound_seen %u force_revert %u), deactivating to pass-through, link down",
				(unsigned)AT_NS_STAGE_C_REVERT_MS,
				(unsigned)ns_inbound_seen,
				(unsigned)ns_force_revert);
			breadcrumb_ex("netstack stage C auto-revert no verified forwarding", true);
			ns_crumb_push(NS_CRUMB_RISKY_FAIL, 120, now_tick);
			netstack_teardown_revert();
			netstack_log_status("stage C auto-reverted to pass-through");
			return;
		}
	}
	/* Activate once detours + link gate are both ready, whichever
	 * finished last. Plugin-thread context, single-flight inside. */
	if (at_ns_stagec_ready(g_ns_stage, g_ns_link_ready, ns_stagea_state,
			       g_netstack_active, ns_activation_failed) &&
	    !ns_reverted)
		netstack_activate_after_dhcp();
	/* Replug after a session end: hooks/claim already live, just
	 * bring the link back up (re-arms the revert window). */
	if (g_netstack_active && !g_link_active && g_ns_link_ready &&
	    !ns_link_cycle_up_at_ms &&
	    !ns_reverted && !ns_activation_failed)
		netstack_set_link(true); /* v7.1: cycle down not undone */
	if (g_netstack_active && g_link_active && ns_user_count == 0 &&
	    g_ms - ns_last_status_log_ms >= 10000u) {
		if (g_ms - ns_walk_last_ms >= 60000u) { ns_walk_last_ms = g_ms; ns_walk_users("stage C active users0"); }
		if (ns_user_count > 0) {
			aw_plugin_log("netstack: v3 user(s) appeared while ACTIVE, re-notifying link");
			ns_link_notified = false;
			ns_notify_link(true);
		}
	}
	if (ns_notify_pending_count && g_netstack_active &&
	    g_link_active && !ns_reverted) {
		uint32_t pending[NS_MAX_USERS];
		uint32_t np = ns_notify_pending_count;
		if (np > NS_MAX_USERS)
			np = NS_MAX_USERS;
		for (uint32_t i = 0; i < np; i++)
			pending[i] = ns_notify_pending_users[i];
		ns_notify_pending_count = 0;
		for (uint32_t i = 0; i < np; i++)
			ns_notify_link_one(pending[i], true);
	}
	if (g_ms - ns_last_status_log_ms >= 10000u) {
		ns_log_samples();
		netstack_log_status("stage C periodic");
	}
}
static void netstack_log_status(const char *why)
{
	ns_last_status_log_ms = g_ms;
	aw_plugin_log("netstack: v2 status (%s) enabled %u stage %u stagea_state %u stagea_next %u strikes %u risky %u bootdisabled %u safemode %u probed %u installed %u active %u claimed %u link %u linkready %u users %u cb %u lockdrop %u reentrant %u titleMAC %s %02X:%02X:%02X:%02X:%02X:%02X",
		why, (unsigned)g_netstack_enabled, (unsigned)g_ns_stage,
		(unsigned)ns_stagea_state, (unsigned)ns_stagea_next,
		(unsigned)ns_strikes, (unsigned)ns_risky_active,
		(unsigned)g_ns_boot_disabled, (unsigned)g_ns_safe_mode,
		(unsigned)ns_probed,
		(unsigned)g_netstack_installed, (unsigned)g_netstack_active,
		(unsigned)ns_interface_claimed,
		(unsigned)g_link_active, (unsigned)g_ns_link_ready,
		(unsigned)ns_user_count,
		(unsigned)ns_cb_calls, (unsigned)ns_lock_dropped,
		(unsigned)ns_reentrant,
		ns_title_mac_valid ? "ok" : "INVALID",
		ns_title_mac[0], ns_title_mac[1], ns_title_mac[2],
		ns_title_mac[3], ns_title_mac[4], ns_title_mac[5]);
	aw_plugin_log("netstack: v2 counters mirror seen %u queued %u skip arp %u dhcp %u notworthy %u no-frame %u queue %u capped %u; verified %u inbound_seen %u reverted %u force_revert %u translate_dropped %u rx_oversize %u",
		(unsigned)ns_mirror_seen, (unsigned)ns_stageb_mirror_queued,
		(unsigned)ns_mirror_skip_arp, (unsigned)ns_mirror_skip_dhcp,
		(unsigned)ns_mirror_skip_notworthy,
		(unsigned)ns_mirror_skip_no_frame,
		(unsigned)ns_mirror_skip_queue,
		(unsigned)ns_stageb_mirror_capped,
		(unsigned)ns_verified_inbound, (unsigned)ns_inbound_seen,
		(unsigned)ns_reverted, (unsigned)ns_force_revert,
		(unsigned)ns_translate_dropped, (unsigned)ns_rx_oversize);
	aw_plugin_log("netstack: tx queued %u sent %u dropped %u completed %u no-complete %u flushed %u failed %u; rx delivered %u filtered %u no-user %u",
		(unsigned)ns_tx_queued, (unsigned)ns_tx_sent, (unsigned)ns_tx_dropped,
		(unsigned)ns_tx_completed, (unsigned)ns_tx_no_complete,
		(unsigned)ns_tx_flushed,
		(unsigned)ns_tx_failed, (unsigned)ns_rx_delivered,
		(unsigned)ns_rx_filtered, (unsigned)ns_rx_no_user);
	aw_plugin_log("netstack: v3 diag attach_seen %u capture_seen %u walk_found %u walk_nearmiss %u tx_fwd_no_complete %u",
		(unsigned)ns_attach_seen, (unsigned)ns_capture_seen,
		(unsigned)ns_walk_found, (unsigned)ns_walk_nearmiss,
		(unsigned)ns_tx_fwd_no_complete);
	{
		char tip[16], tgw[16], tdns[16];
		ip_str(ns_nat.cfg.title_ip, tip);
		ip_str(ns_nat.cfg.title_gw, tgw);
		ip_str(ns_nat.cfg.title_dns, tdns);
		aw_plugin_log("netstack: v6 nat title %s gw %s dns %s mappings %u tx_nat %u tx_lan %u tx_arp_proxy %u tx_dhcp_ans %u tx_drop frag %u notitle %u nophone %u bcast %u othersrc %u rx_nat %u rx_nomap %u rx_notus %u eth_up %u eth_down_seen %u eth_trans %u getlink_orig 0x%08X",
			tip, tgw, tdns,
			(unsigned)at_nat_mapping_count(&ns_nat),
			(unsigned)ns_nat.tx_nat_forwarded,
			(unsigned)ns_nat.tx_lan_local,
			(unsigned)ns_nat.tx_arp_proxy,
			(unsigned)ns_nat.tx_dhcp_answered,
			(unsigned)ns_nat.tx_drop_fragment,
			(unsigned)ns_nat.tx_drop_no_title_ip,
			(unsigned)ns_nat.tx_drop_no_phone,
			(unsigned)ns_nat.tx_drop_bcast,
			(unsigned)ns_nat.tx_drop_other_src,
			(unsigned)ns_nat.rx_nat_delivered,
			(unsigned)ns_nat.rx_no_mapping,
			(unsigned)ns_nat.rx_not_for_us,
			(unsigned)ns_eth_up, (unsigned)ns_eth_down_seen,
			(unsigned)ns_eth_transitions,
			(unsigned)ns_getlink_orig_ret);
		aw_plugin_log("netstack: v6 frameclass tx arp %u dhcp %u dns %u tcp %u udp %u icmp %u otherip %u nonip %u bcast %u; rx arp %u dhcp %u",
			(unsigned)ns_nat.tx_arp, (unsigned)ns_nat.tx_dhcp,
			(unsigned)ns_nat.tx_dns, (unsigned)ns_nat.tx_tcp,
			(unsigned)ns_nat.tx_udp, (unsigned)ns_nat.tx_icmp,
			(unsigned)ns_nat.tx_other_ip, (unsigned)ns_nat.tx_non_ip,
			(unsigned)ns_nat.tx_bcast_mcast,
			(unsigned)ns_nat.rx_arp, (unsigned)ns_nat.rx_dhcp);
	}
	aw_plugin_log("netstack: v7 getlink_a0 hist 1:%u 2:%u 3:%u 8:%u 11:%u xmit_orig ok %u err %u probe_valid %u eth_up %u", (unsigned)ns_getlink_a0_hist[1],(unsigned)ns_getlink_a0_hist[2],(unsigned)ns_getlink_a0_hist[3],(unsigned)ns_getlink_a0_hist[8],(unsigned)ns_getlink_a0_hist[11],(unsigned)ns_xmit_orig_ok,(unsigned)ns_xmit_orig_err,(unsigned)ns_probe_valid,(unsigned)ns_eth_up);
	aw_plugin_log("netstack: v7 diag dns_redir %u mss_clamp %u generic %u frag_fwd %u dhcp_fwd %u dhcp_phone_offer %u arp_fwd %u arp_proxy_assumed %u assumed_gw_dns %u rx_dhcp_deliv %u rx_arp_deliv %u rx_icmp_err %u gw_assumed %u dns_assumed %u title_phone_ip %s",
		(unsigned)ns_nat.tx_dns_redirected,
		(unsigned)ns_nat.tx_mss_clamped,
		(unsigned)ns_nat.tx_generic_proto,
		(unsigned)ns_nat.tx_frag_forwarded,
		(unsigned)ns_nat.tx_dhcp_forwarded,
		(unsigned)ns_nat.tx_dhcp_phone_offer,
		(unsigned)ns_nat.tx_arp_forwarded,
		(unsigned)ns_nat.tx_arp_proxy_assumed_gw,
		(unsigned)ns_nat.learn_assumed_gw_dns,
		(unsigned)ns_nat.rx_dhcp_delivered,
		(unsigned)ns_nat.rx_arp_delivered,
		(unsigned)ns_nat.rx_icmp_error_delivered,
		(unsigned)ns_nat.cfg.title_gw_assumed,
		(unsigned)ns_nat.cfg.title_dns_assumed,
		ns_nat.cfg.title_phone_ip ? "set" : "none");
	{
		char tpi[16], tti[16];
		ip_str(ns_nat.cfg.title_phone_ip, tpi);
		ip_str(ns_nat.dhcp_tentative_ip, tti);
		aw_plugin_log("netstack: v7.3 diag rx_dhcp_reject %u tx_dhcp_bridge %u tx_dhcp_identity %u tx_dhcp_starved %u learn_reject %u dhcp_collapse %u tx_overlap_local %u rx_arp_req_answered %u usb_stale_cb %u bridge_suppressed %u arp_proxy_suppressed %u gate_repeat_bridge %u gate_repeat_arp %u gate_open dhcp %u arp %u title_phone %s tentative %s rx_data %u l2_da_rw %u arp_da_rw %u tcp53_nat %u decline_fwd %u xid_expired %u arp_ans_rl %u user_evicted %u notify_pending %u gate_close expired %u eth_up %u session %u lan %u fallback id %u bridge %u phone_fresh %u lan_recent %u evict_race %u tx_data_sent %u rx_data_shell %u",
			(unsigned)ns_nat.rx_dhcp_reject,
			(unsigned)ns_nat.tx_dhcp_bridge,
			(unsigned)ns_nat.tx_dhcp_identity,
			(unsigned)ns_nat.tx_dhcp_starved,
			(unsigned)ns_nat.learn_reject,
			(unsigned)ns_nat.dhcp_collapse,
			(unsigned)ns_nat.tx_overlap_local,
			(unsigned)ns_nat.rx_arp_req_answered,
			(unsigned)usb_stale_cb,
			(unsigned)ns_nat.tx_bridge_suppressed,
			(unsigned)ns_nat.tx_arp_proxy_suppressed,
			(unsigned)ns_nat.tx_gate_repeat_bridge,
			(unsigned)ns_nat.tx_gate_repeat_arp,
			(unsigned)ns_nat.dhcp_gate_open,
			(unsigned)ns_nat.arp_gate_open, tpi, tti,
			(unsigned)ns_nat.rx_data_delivered,
			(unsigned)ns_nat.tx_l2_da_rewritten,
			(unsigned)ns_nat.tx_arp_da_rewritten,
			(unsigned)ns_nat.tx_tcp53_nat,
			(unsigned)ns_nat.tx_decline_release_fwd,
			(unsigned)ns_nat.rx_dhcp_xid_expired,
			(unsigned)ns_nat.rx_arp_answer_rate_limited,
			(unsigned)ns_user_evicted,
			(unsigned)ns_notify_pending_count,
			(unsigned)ns_nat.tx_gate_close_expired,
			(unsigned)ns_nat.tx_gate_close_eth_up,
			(unsigned)ns_nat.tx_gate_close_session,
			(unsigned)ns_nat.tx_gate_close_lan,
			(unsigned)ns_nat.tx_dhcp_fallback_identity,
			(unsigned)ns_nat.tx_dhcp_fallback_bridge,
			(unsigned)ns_phone_fresh_now(),
			(unsigned)at_nat_lan_recent(&ns_nat, g_ms,
						    AT_NS_LAN_RECENT_MS),
			(unsigned)ns_user_evict_race,
			(unsigned)ns_tx_data_sent,
			(unsigned)ns_rx_data_delivered_shell);
	}
	aw_plugin_log("netstack: v5 diag not_forwarded_no_user %u tx_mirrored %u rx_revalidate_fail %u getlink original %u merged %u answered %u xmit_original %u teardowns %u",
		(unsigned)ns_tx_not_forwarded_no_user,
		(unsigned)ns_tx_mirrored,
		(unsigned)ns_rx_revalidate_fail,
		(unsigned)ns_getlink_original,
		(unsigned)ns_getlink_merged,
		(unsigned)ns_getlink_answered,
		(unsigned)ns_xmit_original,
		(unsigned)ns_teardown_count);
	if (g_ns_stage >= 1 && g_ns_stage <= 3) { /* XAM flags read-only here */
		uint32_t xam = MmIsAddressValid((const void *)(uintptr_t)NS_XAM_NIC_FLAGS) ?
			*(volatile uint32_t *)(uintptr_t)NS_XAM_NIC_FLAGS : 0xFFFFFFFFu;
		aw_plugin_log("netstack: v2 stage %c XAM NIC flags 0x%08X (read-only, UsbEnet bit %u)",
			ns_stage_letter(),
			(unsigned)xam, (unsigned)((xam >> 3) & 1u));
	}
	for (int i = 0; i < NS_H_COUNT; i++) {
		NsHook *h = &ns_hooks[i];
		if (!h->count && !at_ns_stage_passthrough(g_ns_stage))
			continue;
		aw_plugin_log("netstack: hook %s count %u last args %08X %08X %08X %08X %08X %08X %08X %08X ret %08X installed %u",
			ns_names[i], (unsigned)h->count,
			(unsigned)h->last_args[0], (unsigned)h->last_args[1],
			(unsigned)h->last_args[2], (unsigned)h->last_args[3],
			(unsigned)h->last_args[4], (unsigned)h->last_args[5],
			(unsigned)h->last_args[6], (unsigned)h->last_args[7],
			(unsigned)h->last_ret, (unsigned)h->installed);
	}
}
/* v6: sync NAT config from plugin lease + title MAC. Plugin thread
 * only (activation/poll/session). Learned title identity survives. */
static uint32_t ns_parse_ipv4(const char *p)
{
	uint32_t v = 0, part = 0, parts = 0;
	bool any = false;
	for (;; p++) {
		if (*p >= '0' && *p <= '9') {
			part = part * 10u + (uint32_t)(*p - '0');
			if (part > 255u)
				return 0;
			any = true;
		} else if (*p == '.' && any && parts < 3) {
			v = (v << 8) | part;
			part = 0;
			parts++;
			any = false;
		} else {
			break;
		}
	}
	if (!any || parts != 3)
		return 0;
	if (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
		return 0; /* R8 trailing junk rejected */
	return (v << 8) | part;
}
static bool ns_identity_loaded;
static uint32_t ns_identity_saved_ip;
static uint32_t ns_identity_load_try_ms, ns_identity_save_try_ms;
static uint32_t ns_identity_saved_gw, ns_identity_saved_dns;
static uint32_t ns_identity_load_tries;
static void ns_nat_sync(void)
{
	if (!ns_nat_inited) {
		AtNatConfig cfg;
		memset(&cfg, 0, sizeof cfg);
		at_nat_init(&ns_nat, &cfg);
		ns_nat.cfg.title_mask = 0xffffff00u; /* effective /24 */
		ns_nat_inited = true;
	}
	/* v7 identity persistence: learned title IP/gw/dns survive
	 * reboot (real-pull boot had title 0.0.0.0 at ACTIVE because
	 * no title TX had happened yet that boot). File beside .xex:
	 * "title_ip gw dns" dotted, written when learned. */
	if (!ns_identity_loaded && ns_nat.cfg.title_ip) {
		ns_identity_loaded = true; /* R8 live-learned wins */
		aw_plugin_log("netstack: v7.2 identity load skipped, live title_ip already learned");
	}
	if (!ns_identity_loaded &&
	    g_ms - ns_identity_load_try_ms >=
		    (ns_identity_load_tries == 0 ? 10000u :
		     ns_identity_load_tries == 1 ? 60000u : 300000u)) {
		char buf[128];
		uint32_t len;
		ns_identity_load_try_ms = g_ms ? g_ms : 1;
		ns_identity_load_tries++;
		len = aw_read_file("anytether_identity.txt",
					    buf, sizeof buf - 1);
		if (len) {
			uint32_t lip = 0, lgw = 0, ldns = 0;
			uint32_t lphone = 0, lmask = 0;
			char *tok[5];
			uint32_t ntok = 0;
			buf[len] = 0;
			{
				char *q = buf;
				while (*q && ntok < 5) {
					while (*q == ' ' || *q == '\t' ||
					       *q == '\r' || *q == '\n')
						q++;
					if (!*q)
						break;
					tok[ntok++] = q;
					while (*q && *q != ' ' && *q != '\t' &&
					       *q != '\r' && *q != '\n')
						q++;
					if (*q)
						*q++ = 0;
				}
			}
			if (ntok >= 1) lip = ns_parse_ipv4(tok[0]);
			if (ntok >= 2) lgw = ns_parse_ipv4(tok[1]);
			if (ntok >= 3) ldns = ns_parse_ipv4(tok[2]);
			if (ntok >= 4) lphone = ns_parse_ipv4(tok[3]);
			if (ntok >= 5) lmask = ns_parse_ipv4(tok[4]);
			/* Phone-subnet check even conn_ip=0 via
			 * persisted phone subnet / last lease. */
			uint32_t vphone = conn_ip ? conn_ip :
				lphone ? lphone : ns_nat.last_phone_ip;
			uint32_t vmask = dhcp_mask ? dhcp_mask :
				lmask ? lmask : ns_nat.last_phone_mask;
			if (lip && at_nat_identity_valid(lip, lgw, ldns,
							vphone, vmask)) {
				ns_identity_loaded = true;
				if (!ns_nat.cfg.title_ip)
					ns_nat.cfg.title_ip = lip;
				if (!ns_nat.cfg.title_gw)
					ns_nat.cfg.title_gw = lgw;
				if (!ns_nat.cfg.title_dns)
					ns_nat.cfg.title_dns = ldns;
				ns_identity_saved_ip = lip;
				ns_identity_saved_gw = lgw;
				ns_identity_saved_dns = ldns;
				if (lgw == ((lip & 0xffffff00u) | 1u))
					ns_nat.cfg.title_gw_assumed = true;
				if (ldns == ((lip & 0xffffff00u) | 1u))
					ns_nat.cfg.title_dns_assumed = true;
				aw_plugin_log("netstack: v7.2 identity loaded gw %u dns %u",
					      (unsigned)!!lgw,
					      (unsigned)!!ldns);
			} else {
				aw_plugin_log("netstack: v7.2 identity file REJECTED try %u (retry backoff)",
					      (unsigned)ns_identity_load_tries);
				if (ns_identity_load_tries >= 4)
					ns_identity_loaded = true;
			}
		} else if (ns_identity_load_tries >= 4) {
			ns_identity_loaded = true; /* no file, stop */
		}
	}
	if (ns_nat.cfg.title_ip &&
	    (ns_nat.cfg.title_ip != ns_identity_saved_ip ||
	     (!ns_nat.cfg.title_gw_assumed &&
	      ns_nat.cfg.title_gw != ns_identity_saved_gw) ||
	     (!ns_nat.cfg.title_dns_assumed &&
	      ns_nat.cfg.title_dns != ns_identity_saved_dns)) &&
	    g_ms >= 5000u && g_ms - ns_identity_save_try_ms >= 10000u &&
	    at_nat_identity_valid(ns_nat.cfg.title_ip, ns_nat.cfg.title_gw,
				  ns_nat.cfg.title_dns, conn_ip, dhcp_mask)) {
		ns_identity_save_try_ms = g_ms ? g_ms : 1;
		/* Save even assumed gw/dns: title IP alone is the
		 * critical pre-pull identity; .1 re-marked assumed
		 * on load above. */
		char ib[96], a[16], b[16], c2[16], d2[16], e2[16];
		ip_str(ns_nat.cfg.title_ip, a);
		ip_str(ns_nat.cfg.title_gw, b);
		ip_str(ns_nat.cfg.title_dns, c2);
		ip_str(conn_ip ? conn_ip : ns_nat.last_phone_ip, d2);
		ip_str(dhcp_mask ? dhcp_mask : ns_nat.last_phone_mask, e2);
		int n = aw_snprintf(ib, sizeof ib, "%s %s %s %s %s\n",
				    a, b, c2, d2, e2);
		if (n > 0 && n < (int)sizeof ib &&
		    aw_write_file("anytether_identity.txt", ib,
					   (uint32_t)n)) {
			ns_identity_saved_ip = ns_nat.cfg.title_ip;
			ns_identity_saved_gw = ns_nat.cfg.title_gw;
			ns_identity_saved_dns = ns_nat.cfg.title_dns;
			aw_plugin_log("netstack: v7 identity saved for next boot");
		}
	}
	if (ns_title_mac_valid)
		memcpy(ns_nat.cfg.title_mac, ns_title_mac, 6);
	at_nat_set_phone(&ns_nat, conn_ip, dhcp_gateway, dhcp_dns,
			 dhcp_mask, our_mac, gw_mac, gw_mac_known);
	if (conn_ip && dhcp_mask && ns_nat.cfg.title_ip &&
	    (ns_nat.cfg.title_ip & dhcp_mask) == (conn_ip & dhcp_mask) &&
	    ns_nat.cfg.title_ip != ns_nat.cfg.title_phone_ip) {
		aw_plugin_log("netstack: v7.2 identity title_ip in phone subnet, clearing stale identity");
		ns_nat.cfg.title_ip = 0;
		ns_nat.cfg.title_gw = 0;
		ns_nat.cfg.title_dns = 0;
		ns_identity_saved_ip = 0;
	}
}
static void ns_log_samples(void)
{
	uint32_t head = ns_sample_head;
	uint32_t logged_this = 0;
	if (head - ns_sample_logged > 32u)
		ns_sample_logged = head - 32u; /* R2 newest window */
	while (ns_sample_logged < head && logged_this < 32u) {
		logged_this++;
		NsFrameSample *sm = &ns_samples[ns_sample_logged & 127u];
		char s1[16], s2[16];
		ip_str(sm->fi.src_ip, s1);
		ip_str(sm->fi.dst_ip, s2);
		aw_plugin_log("netstack: v7 frame %s len %u ethertype 0x%04X proto %u %s:%u -> %s:%u arp %u dhcp %u dns %u bcast %u",
			sm->dir ? "rx" : "tx", (unsigned)sm->len,
			(unsigned)sm->fi.ethertype, (unsigned)sm->fi.ip_proto,
			s1, (unsigned)sm->fi.src_port, s2,
			(unsigned)sm->fi.dst_port, (unsigned)sm->fi.is_arp,
			(unsigned)sm->fi.is_dhcp, (unsigned)sm->fi.is_dns,
			(unsigned)sm->fi.is_bcast);
		ns_sample_logged++;
	}
	if (ns_sample_logged < head)
		ns_sample_logged = head; /* cap: counters carry the rest */
}
/* Deliver one frame to registered users; returns deliveries. */
static uint32_t ns_deliver_to_users(const uint8_t *eth, uint32_t len)
{
	uint32_t dest_class;
	if (eth[0] == 0xFF && eth[1] == 0xFF && eth[2] == 0xFF &&
	    eth[3] == 0xFF && eth[4] == 0xFF && eth[5] == 0xFF)
		dest_class = 4;
	else if (eth[0] & 1u)
		dest_class = 3;
	else if (memcmp(eth, ns_title_mac, 6) == 0 ||
		 memcmp(eth, our_mac, 6) == 0)
		dest_class = 1;
	else
		dest_class = 0;
	NsUser users[NS_MAX_USERS];
	uint32_t n = ns_snapshot_users(users);
	if (!n) {
		ns_rx_no_user++;
		return 0;
	}
	uint32_t delivered = 0;
	for (uint32_t i = 0; i < n; i++) {
		if (!(users[i].mask & (1u << dest_class)) ||
		    !at_ns_code_ptr_plausible(users[i].recv_cb) ||
		    !ns_user_still_registered(&users[i])) {
			ns_rx_filtered++;
			continue;
		}
		if (!ns_user_revalidate(&users[i])) {
			ns_rx_revalidate_fail++;
			ns_unregister_user(users[i].attach_info);
			continue;
		}
		if (!ns_user_still_registered(&users[i]) ||
		    !ns_user_revalidate(&users[i]))
			continue; /* R5 TOCTOU second pair */
		ns_cb_calls++;
		typedef void (*RecvCb)(uint32_t, const uint8_t *, uint32_t, uint32_t, uint32_t);
		((RecvCb)(uintptr_t)users[i].recv_cb)(users[i].ctx, eth, len,
			NS_IFACE, dest_class);
		ns_rx_delivered++;
		delivered++;
	}
	return delivered;
}
// RX: deliver a received Ethernet frame to registered XNet users.
// Called from rx_dispatch (plugin thread) for every frame while
// Stage C is active, before the plugin's own DHCP/ARP/ICMP sees it
// (parallel stacks, as AnyWiFi360 did). Mutable copy translated
// own -> title so XNet sees its identity; caller's buffer untouched.
// Oversize or untranslatable frames are dropped + counted, never
// delivered untranslated (that would leak the own-MAC identity).
static void netstack_rx_deliver(const uint8_t *eth_in, uint32_t len)
{
	if (!g_netstack_active || !g_link_active || len < 14)
		return;
	uint16_t ethertype = (uint16_t)((eth_in[12] << 8) | eth_in[13]);
	if (ethertype == 0x888E)
		return;
	if (len > NS_FRAME_MAX || !ns_title_mac_valid) {
		ns_rx_oversize++;
		return;
	}
	ns_sample_frame(1, eth_in, len);
	ns_nat_sync();
	static uint8_t ns_rx_copy[NS_FRAME_MAX];
	memcpy(ns_rx_copy, eth_in, len);
	/* v6: only NAT-mapping matches (or title-on-phone-subnet)
	 * are delivered, rewritten to title identity. Plugin's own
	 * DHCP/ARP/ping returns DROP here; plugin stack handles it
	 * in parallel in rx_dispatch. v5 delivered everything
	 * translated, so broadcast/ARP noise counted as progress. */
	uint32_t arp_ans_before = ns_nat.rx_arp_req_answered;
	uint32_t rx_data_before = ns_nat.rx_data_delivered;
	if (at_nat_inbound(&ns_nat, ns_rx_copy, len, g_ms) !=
	    AT_NAT_RX_DELIVER)
		return;
	if (ns_nat.rx_arp_req_answered != arp_ans_before) {
		uint8_t arp_reply[60];
		memset(arp_reply, 0, sizeof arp_reply);
		memcpy(arp_reply, ns_rx_copy, len < 60 ? len : 60);
		tx_eth(arp_reply, 60);
		return;
	}
	{
		AtFrameInfo dfi;
		if (at_frame_classify(ns_rx_copy, len, &dfi) && dfi.is_dhcp &&
		    ns_log_cap_dhcp++ < 16)
			aw_plugin_log("netstack: v7.2 rx_dhcp_delivered msg %u tentative %u title_phone_set %u",
				      (unsigned)dfi.dhcp_msgtype,
				      (unsigned)(ns_nat.dhcp_tentative_ip != 0),
				      (unsigned)(ns_nat.cfg.title_phone_ip != 0));
	}
	uint32_t delivered_here = ns_deliver_to_users(ns_rx_copy, len);
	/* Verified inbound half (v6 stricter): NAT-matched IP frame
	 * delivered, not ARP/broadcast/plugin ping. */
	{
		AtFrameInfo vfi;
		bool dhcp_any = at_frame_classify(ns_rx_copy, len, &vfi) &&
			vfi.is_dhcp;
		/* F3/F6: shell rx-data counter increments only
		 * after actual delivery to a user; verified
		 * inbound half additionally requires release
		 * evidence, so Ethernet-in DNS redirect earns
		 * no verified credit pre-pull. */
		if (delivered_here && ethertype == 0x0800 && !dhcp_any &&
		    ns_nat.rx_data_delivered > rx_data_before &&
		    !at_ns_is_plugin_ping_reply(ns_rx_copy, len, ping_id))
			ns_rx_data_delivered_shell++;
		if (delivered_here && !ns_inbound_seen && !ns_force_revert &&
		    ns_release_evidence_now() &&
		    ethertype == 0x0800 && !dhcp_any &&
		    ns_nat.rx_data_delivered > rx_data_before &&
		    !at_ns_is_plugin_ping_reply(ns_rx_copy, len, ping_id)) {
		ns_inbound_seen = true;
		aw_plugin_log("netstack: v6 verified inbound half: NAT frame delivered to XNet user (len %u), awaiting outbound",
			(unsigned)len);
		}
	}
}
// TX queue drain, plugin thread only (from pump). Bounded per call
// so a burst cannot starve RX; completions fired at queue time.
// Queued copy translated title -> own before RNDIS bulk wrap via
// tx_eth. Untranslatable / title-MAC-unknown frames are dropped +
// counted, never sent with the title SA over the phone link.
static void netstack_tx_drain(void)
{
	if (ns_flush_requested) {
		ns_flush_requested = false;
		for (int i = 0; i < NS_TX_SLOTS; i++)
			if (__sync_bool_compare_and_swap(&ns_tx[i].state, 2, 0))
				ns_tx_flushed++;
	}
	if (!device_present ||
	    (!(g_netstack_active && g_link_active) &&
	     !(g_ns_stage == 2 && ns_stageb_armed)))
		return;
	ns_nat_sync();
	/* v7.1 fairness: prio budget 12/16 when bulk queued, FIFO
	 * seq within class, LOCAL/DROP don't consume send budget
	 * (bounded 64 iterations). */
	{
		bool bulk_q = false;
		for (int q = 0; q < NS_TX_SLOTS; q++)
			if (ns_tx[q].state == 2 && !ns_tx[q].prio) bulk_q = true;
		uint32_t prio_budget = at_ns_queue_prio_budget(16, bulk_q);
		uint32_t prio_used = 0, sent = 0;
	for (int iter = 0; iter < 64 && sent < 16; iter++) {
		int i = -1; uint32_t best_seq = 0xffffffffu;
		bool want_prio = prio_used < prio_budget;
		for (int pass = 0; pass < 2 && i < 0; pass++) {
			bool cls = pass == 0 ? want_prio : !want_prio;
			for (int q = 0; q < NS_TX_SLOTS; q++) {
				if (ns_tx[q].state != 2 || ns_tx[q].prio != cls)
					continue;
				if (ns_tx[q].seq < best_seq) {
					best_seq = ns_tx[q].seq; i = q;
				}
			}
		}
		if (i < 0) break;
		if (!__sync_bool_compare_and_swap(&ns_tx[i].state, 2, 3))
			continue;
		if (ns_tx[i].prio) prio_used++;
		bool ok = false;
		uint32_t tx_data_before = ns_nat.tx_nat_forwarded;
		ns_sample_frame(0, ns_tx[i].data, ns_tx[i].len);
		if (g_ns_stage == 2) {
			/* Stage B mirror: legacy translate path. */
			if (!ns_title_mac_valid ||
			    at_translate_outbound(ns_tx[i].data, ns_tx[i].len,
						  ns_title_mac, our_mac) ==
				    AT_TRANSLATE_INVALID) {
				ns_translate_dropped++;
				ns_tx_failed++;
			} else {
				ok = tx_eth(ns_tx[i].data, ns_tx[i].len);
				if (ok) ns_tx_sent++; else ns_tx_failed++;
			}
		} else {
			/* v6 Stage C NAT identity layer. Wired-down
			 * gates ARP proxy + DHCP answer (no racing
			 * the real router while cable is in). */
			static uint8_t reply[NS_FRAME_MAX];
			uint32_t reply_len = 0;
			/* F1: probe evidence only; gate/title-phone
			 * freshness is judged inside NAT, never
			 * fed back as wired_down (self-latching). */
			bool wired_down = ns_eth_down_seen && !ns_eth_up;
			uint32_t act = at_nat_outbound(&ns_nat,
				ns_tx[i].data, ns_tx[i].len, wired_down,
				g_ms, reply, sizeof reply, &reply_len);
			if (act == AT_NAT_TX_FORWARD) {
				ok = tx_eth(ns_tx[i].data, ns_tx[i].len);
				if (ok) {
					ns_tx_sent++;
					if (ns_nat.tx_nat_forwarded >
					    tx_data_before)
						ns_tx_data_sent++;
				} else {
					ns_tx_failed++;
					at_nat_tx_failed(&ns_nat);
				}
			} else if (act == AT_NAT_TX_REPLY_TO_TITLE &&
				   reply_len) {
				uint32_t d = ns_deliver_to_users(reply,
								 reply_len);
				ok = d > 0;
				if (ns_log_cap_reply++ < 16) aw_plugin_log("netstack: v6 reply to title len %u delivered %u (arp_proxy %u dhcp_answered %u)",
					(unsigned)reply_len, (unsigned)d,
					(unsigned)ns_nat.tx_arp_proxy,
					(unsigned)ns_nat.tx_dhcp_answered);
			}
			/* LOCAL_ONLY/DROP: counted in ns_nat, no phone
			 * send. Original already carried it (mirror-
			 * complete hook), LAN/FTP unaffected. */
		}
		if (ok) sent++;
		__sync_lock_release(&ns_tx[i].state);
		if (ok && g_ns_stage == 3 && g_netstack_active &&
		    ns_nat.tx_nat_forwarded > tx_data_before &&
		    ns_release_evidence_now() &&
		    ns_inbound_seen && !ns_verified_inbound &&
		    !ns_force_revert) {
			/* R9 reply-to-title local ok never verifies */
			ns_verified_inbound = true;
			aw_plugin_log("netstack: v6 VERIFIED forwarding: NAT outbound after NAT inbound delivery, auto-revert disarmed");
			breadcrumb_ex("netstack stage C verified forwarding", true);
		}
	}
	}
}
static bool ns_frame_plausible(uint32_t ptr, uint32_t len)
{
	if (ptr < 0x20000000u || ptr >= 0xC0000000u || /* v84: XNet frames live at 0x3001xxxx (title mem), proven by xmit last_args */
	    len < 14 || len > NS_FRAME_MAX)
		return false;
	/* v73: descriptor-scan candidates are untrusted words; check
	 * both ends before reading header/SA (MmIsAddressValid is
	 * already called in hook context by ns_parse_user/attach). */
	/* v7.1: validate every 4 KiB page spanned (len<=1518) */
	{
		uint32_t end = ptr + len - 1u;
		uint32_t page;
		if (end < ptr)
			return false;
		for (page = ptr & ~0xFFFu; ; page += 0x1000u) {
			uint32_t probe = page < ptr ? ptr : page;
			if (!MmIsAddressValid((const void *)(uintptr_t)probe))
				return false;
			if (page >= (end & ~0xFFFu))
				break;
		}
		if (!MmIsAddressValid((const void *)(uintptr_t)end))
			return false;
	}
	const uint8_t *eth = (const uint8_t *)(uintptr_t)ptr;
	uint16_t ethertype = (uint16_t)((eth[12] << 8) | eth[13]);
	if (ethertype < 0x0600)
		return false;
	/* Source must be us: title MAC (XNet) or adapter MAC. This is
	 * what keeps a wrong signature guess from eating random calls. */
	if (ns_title_mac_valid && memcmp(eth + 6, ns_title_mac, 6) == 0)
		return true;
	return memcmp(eth + 6, our_mac, 6) == 0;
}
static bool ns_queue_tx(uint32_t frame_ptr, uint32_t len)
{
	/* v6 priority: ARP/DHCP/DNS/ICMP may use all 64 slots, bulk
	 * only first 48, so control frames are never queue-dropped
	 * behind bulk (v5 dropped 67/160). Header-only classify,
	 * hook-safe. */
	AtFrameInfo fi;
	bool classified = at_frame_classify_lite(
		(const uint8_t *)(uintptr_t)frame_ptr, len, &fi);
	bool prio = classified &&
		    (fi.is_arp || fi.is_dhcp || fi.is_dns ||
		     fi.ip_proto == 1);
	/* v7: skip queueing known-LAN bulk copies in hook. v6
	 * queued 528 dropped 256 Ethernet-in; LAN FTP copies starved
	 * internet TCP. Original already carries LAN frame. Only
	 * skip when title identity known and dst in title subnet
	 * and not DNS/DHCP/ARP/ICMP (learning/control). */
	if (classified && !prio && ns_nat.cfg.title_ip &&
	    ns_nat.cfg.title_mask && fi.dst_ip &&
	    (fi.dst_ip & ns_nat.cfg.title_mask) ==
		    (ns_nat.cfg.title_ip & ns_nat.cfg.title_mask) &&
	    fi.src_ip == ns_nat.cfg.title_ip) {
		ns_nat.tx_lan_local++;
		at_nat_note_lan_frame(&ns_nat, g_ms);
		return true;
	}
	if (prio) {
		/* P2 prio enqueue cap: leave >=16 bulk slots */
		uint32_t prio_q = 0;
		for (int q = 0; q < NS_TX_SLOTS; q++)
			if (ns_tx[q].state && ns_tx[q].prio)
				prio_q++;
		if (prio_q >= 48u) {
			ns_tx_dropped++;
			return false;
		}
	}
	for (int pass = 0; pass < 2; pass++) {
	for (int ii = 0; ii < NS_TX_SLOTS; ii++) {
		int i = prio ? (pass == 0 ? 48 + ii : ii - 16) : ii;
		if (prio && pass == 0 && ii >= 16) continue;
		if (prio && pass == 1 && (ii < 16 || ii >= 64)) continue;
		if (!prio && ii >= 48) continue;
		if (i < 0 || i >= NS_TX_SLOTS) continue;
		if (!__sync_bool_compare_and_swap(&ns_tx[i].state, 0, 1))
			continue;
		ns_tx[i].len = len;
		ns_tx[i].seq = __sync_fetch_and_add(&ns_tx_seq, 1);
		ns_tx[i].prio = prio;
		memcpy(ns_tx[i].data, (const void *)(uintptr_t)frame_ptr, len);
		__sync_synchronize();
		ns_tx[i].state = 2;
		ns_tx_queued++;
		return true;
	}
	}
	ns_tx_dropped++;
	return false;
}
static uint32_t ns_hook_common(int idx, uint32_t a0, uint32_t a1, uint32_t a2,
	uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7)
{
	NsHook *h = &ns_hooks[idx];
	NsUser pending_users[4]; uint32_t pending_count = 0; /* R5 all candidates */
	/* v53 DPC audit: hooks may run at DPC level. Pass-through
	 * (Stage A/B / not yet active) is counters ONLY (v58 B adds a
	 * bounded frame copy to the mirror queue): no logging, no
	 * file I/O, no tick query, no breadcrumb. last_args/last_ret
	 * are recorded only on the active path below. */
	h->count++;
	{ uint32_t _a[8] = { a0,a1,a2,a3,a4,a5,a6,a7 };
	  for (int i = 0; i < 8; i++) h->last_args[i] = _a[i]; }
	if (idx == NS_H_ATTACH) ns_attach_seen++;
	if (!h->installed || !g_netstack_active ||
	    at_ns_stage_passthrough(g_ns_stage)) {
		/* v55 Stage C pre-activation: capture Attach users so
		 * link notify/TX completion have someone to call once
		 * active; everything else stays pure pass-through.
		 * Bounded lock + pointer validation only, no logging. */
		if (h->installed && g_ns_stage == 3 && idx != NS_H_DETACH &&
		    !ns_reverted &&
		    at_ns_capture_due((uint32_t)idx, h->count,
				      ns_user_count)) {
			/* v3 capture from hook args (Xmit/GetLink may
			 * carry the user ptr; Attach may never re-fire);
			 * v4 throttled: Attach always, others sparse,
			 * none once a user is known (DPC load). */
			/* Trusted sources only: Attach args, or
			 * NicXmit a0 (the user handle). Other
			 * hooks/args are not registration sources. */
			uint32_t cand[4] = { a0, a1, a2, a3 };
			int ncand = idx == NS_H_ATTACH ? 4 :
				idx == NS_H_XMIT ? 1 : 0;
			for (int i = 0; i < ncand; i++) {
				NsUser u;
				if (ns_parse_user(cand[i], &u) ||
				    ns_parse_attach_info(cand[i], &u)) {
					ns_capture_seen++;
					if (idx == NS_H_ATTACH) {
						if (pending_count < 4)
							pending_users[pending_count++] = u;
					} else
						ns_register_user(&u);
				}
			}
		} else if (h->installed && g_ns_stage == 3 &&
		    idx == NS_H_DETACH) {
			ns_unregister_user(a0);
			ns_unregister_user(a1);
			ns_unregister_user(a2);
		}
		/* v58 Stage B mirror, v73 ICMP only: copy outbound ICMP
		 * test frames to the phone, then ALWAYS call the original so
		 * Ethernet keeps carrying. ARP/DHCP are never mirrored
		 * (skip counters). Queued copy is translated title->own
		 * in TX drain. Cap bounds the copy rate; queue-full drops
		 * the copy, never the original. Counters/args only here:
		 * no logging/file I/O at DPC level. */
		if (h->installed && g_ns_stage == 2 && ns_stageb_armed &&
		    idx == NS_H_XMIT) {
			ns_mirror_seen++;
			uint32_t cand[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
			/* v73: v71/v72 seen==no-frame, queued 0 - the
			 * (ptr,len) pair is not adjacent in the args.
			 * Record all 8 words for the stage B report. */
			for (int i = 0; i < 8; i++)
				h->last_args[i] = cand[i];
			uint32_t frame_ptr = 0, frame_len = 0;
			bool found = false;
			for (int i = 0; i < 7 && !found; i++) {
				if (ns_frame_plausible(cand[i], cand[i + 1])) {
					frame_ptr = cand[i];
					frame_len = cand[i + 1];
					found = true;
				}
			}
			if (!found) {
				/* v73 one-level deref: each aligned arg in
				 * kernel range may point at a descriptor;
				 * scan its first 0x40 bytes as overlapping
				 * u32 (ptr,len) pairs. Bounded: 8 args x
				 * 15 pairs, MmIsAddressValid on the
				 * descriptor ends + inside plausible. */
				for (int i = 0; i < 8 && !found; i++) {
					uint32_t base = cand[i];
					if (!ns_ptr_ok(base) ||
					    !MmIsAddressValid((const void *)(uintptr_t)base) ||
					    !MmIsAddressValid((const void *)(uintptr_t)(base + 0x3Cu)))
						continue;
					ns_mirror_deref_scanned++;
					const uint32_t *w =
						(const uint32_t *)(uintptr_t)base;
					for (int j = 0; j < 15; j++) {
						if (!ns_frame_plausible(w[j], w[j + 1]))
							continue;
						frame_ptr = w[j];
						frame_len = w[j + 1];
						found = true;
						ns_mirror_deref_found++;
						break;
					}
				}
			}
			if (!found) {
				ns_mirror_skip_no_frame++;
			} else {
				const uint8_t *eth =
					(const uint8_t *)(uintptr_t)frame_ptr;
				uint32_t ethertype =
					(uint32_t)((eth[12] << 8) | eth[13]);
				uint32_t proto = 0, sport = 0, dport = 0;
				if (ethertype == 0x0800u && frame_len >= 34u &&
				    (eth[14] >> 4) == 4u) {
					uint32_t ihl = (uint32_t)(eth[14] & 0x0Fu) * 4u;
					proto = eth[23];
					if (proto == 17u && ihl >= 20u &&
					    frame_len >= 14u + ihl + 4u) {
						const uint8_t *udp = eth + 14u + ihl;
						sport = (uint32_t)((udp[0] << 8) | udp[1]);
						dport = (uint32_t)((udp[2] << 8) | udp[3]);
					}
				}
				if (ethertype == 0x0806u)
					ns_mirror_skip_arp++;
				else if (proto == 17u && (sport == 67u ||
					 sport == 68u || dport == 67u || dport == 68u))
					ns_mirror_skip_dhcp++;
				else if (!at_ns_stageb_mirror_worthy(ethertype, proto, sport, dport))
					ns_mirror_skip_notworthy++;
				else if (ns_stageb_mirror_queued >=
				    AT_NS_STAGEB_MIRROR_CAP)
					ns_stageb_mirror_capped++;
				else if (ns_queue_tx(frame_ptr, frame_len))
					ns_stageb_mirror_queued++;
				else ns_mirror_skip_queue++;
			}
		}
		if (h->installed || h->target) {
			uint32_t ret = ns_call_original(idx,a0,a1,a2,a3,a4,a5,a6,a7);
			/* v5: record original returns for Xmit/GetLink
			 * in pass-through too — v4's post-revert
			 * ret 0x10000 was stale active-path data and
			 * hid the original's real encoding. */
			if (idx == NS_H_XMIT) {
				h->last_ret = ret;
				ns_xmit_original++;
			} else if (idx == NS_H_GETLINK) {
				h->last_ret = ret;
				ns_getlink_orig_ret = ret;
				ns_getlink_original++;
			}
			if (g_ns_stage == 2 && idx == NS_H_XMIT) {
				ns_stageb_eth_xmit++;
				if (ret)
					ns_stageb_eth_ret_nonzero++;
			}
			if (ret == 0)
				for (uint32_t pi = 0; pi < pending_count; pi++)
					ns_register_user(&pending_users[pi]);
			return ret;
		}
		return 0;
	}
	uint32_t args[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
	for (int i = 0; i < 8; i++)
		h->last_args[i] = args[i];
	if (__sync_add_and_fetch(&ns_hook_depth, 1) > 4) {
		ns_reentrant++;
		__sync_sub_and_fetch(&ns_hook_depth, 1);
		uint32_t r = ns_call_original(idx,a0,a1,a2,a3,a4,a5,a6,a7);
		h->last_ret = r; return r;
	}
	if (idx != NS_H_DETACH &&
	    at_ns_capture_due((uint32_t)idx, h->count, ns_user_count)) {
		int ncand = idx == NS_H_ATTACH ? 4 :
			idx == NS_H_XMIT ? 1 : 0;
		for (int i = 0; i < ncand; i++) {
			NsUser u;
			if (ns_parse_user(args[i], &u) ||
			    ns_parse_attach_info(args[i], &u)) {
				ns_capture_seen++;
				if (idx == NS_H_ATTACH) {
					if (pending_count < 4)
						pending_users[pending_count++] = u;
				} else
					ns_register_user(&u);
			}
		}
	}
	if (idx == NS_H_DETACH) {
		for (int i = 0; i < 3; i++)
			ns_unregister_user(args[i]);
	} else if (idx == NS_H_FLUSH) {
		ns_flush_requested = true;
	} else if (idx == NS_H_GETLINK) {
		if (a0 < 16u)
			ns_getlink_a0_hist[a0]++;
		/* v5: hw a0 is an interface mask (0x3 pre-claim, 0xB
		 * post-claim). Exact UsbEnet shapes answer our state;
		 * mask queries call the original and merge our link
		 * bit, never masking the Ethernet answer (v4 returned
		 * bare 0x10000 for the whole mask, so XNet never saw
		 * true Ethernet state during ACTIVE). An out-parameter
		 * shape is NOT written through. */
		bool a0_is_user = false;
		if (a1 == NS_IFACE) {
			NsUser users[NS_MAX_USERS];
			uint32_t n = ns_snapshot_users(users);
			for (uint32_t i = 0; i < n; i++)
				if (users[i].user == a0 || users[i].attach_info == a0)
					a0_is_user = true;
		}
		uint32_t act = at_ns_linkstate_decide(a0, a1, a0_is_user,
						      g_link_active);
		if (act == AT_NS_LINKSTATE_ANSWER) {
			uint32_t state = g_link_active ? AT_NS_LINKSTATE_UP : 0u;
			h->last_ret = state;
			ns_getlink_answered++;
			__sync_sub_and_fetch(&ns_hook_depth, 1);
			return state;
		}
		if (act == AT_NS_LINKSTATE_MERGE) {
			uint32_t ret = ns_call_original(idx,a0,a1,a2,a3,a4,a5,a6,a7);
			ns_getlink_orig_ret = ret;
			ret |= AT_NS_LINKSTATE_UP;
			ret = at_ns_linkstate_flowb(a0, ret,
				!ns_flowb_wired_now(),
				ns_phone_fresh_now(),
				g_netstack_active && g_link_active);
			h->last_ret = ret;
			ns_getlink_merged++;
			__sync_sub_and_fetch(&ns_hook_depth, 1);
			return ret;
		}
		ns_getlink_original++;
	} else if (idx == NS_H_XMIT && g_link_active) {
		for (int i = 0; i < 7; i++) {
			if (!ns_frame_plausible(args[i], args[i + 1]))
				continue;
			/* v5 mirror-complete: queue a copy to the
			 * phone, then fall through to the original
			 * below so the built-in NIC carries and
			 * completes the frame. NEVER eat a frame
			 * (v4: 30 uncompleted, FTP replies diverted,
			 * title TX wedged, NicXmit never fired
			 * again after revert) and never call the
			 * guessed XmitComplete (its argument, frame
			 * ptr vs descriptor base, is unproven).
			 * Completion-only forwarding is a later
			 * variable after link+RX are proven. */
			NsUser users[NS_MAX_USERS];
			uint32_t n = ns_snapshot_users(users);
			bool sender_known = false;
			for (uint32_t u = 0; u < n; u++)
				for (int j = 0; j < 8; j++)
					if ((users[u].user && args[j] == users[u].user) ||
					    args[j] == users[u].attach_info)
						sender_known = true;
			if (at_ns_xmit_decide(true, true, true,
					      sender_known) ==
			    AT_NS_XMIT_FORWARD_ORIGINAL) {
				if (ns_queue_tx(args[i], args[i + 1]))
					ns_tx_mirrored++;
				if (!sender_known)
					ns_tx_not_forwarded_no_user++;
			}
			break; /* one frame per call; original below */
		}
		/* Original always called: completion + Ethernet. */
	}
	uint32_t ret = ns_call_original(idx, a0, a1, a2, a3, a4, a5, a6, a7);
	if (ret == 0)
		for (uint32_t pi = 0; pi < pending_count; pi++)
			ns_register_user(&pending_users[pi]);
	if (idx == NS_H_GETLINK) {
		ns_getlink_orig_ret = ret;
		ret = at_ns_linkstate_flowb(a0, ret,
			!ns_flowb_wired_now(), ns_phone_fresh_now(),
			g_netstack_active && g_link_active);
	}
	h->last_ret = ret;
	if (idx == NS_H_XMIT) {
		if (ret) ns_xmit_orig_err++; else ns_xmit_orig_ok++;
	}
	__sync_sub_and_fetch(&ns_hook_depth, 1);
	return ret;
}
#define NS_HOOK_FN(name, idx) \
	static uint32_t name(uint32_t a0, uint32_t a1, uint32_t a2, \
		uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6, \
		uint32_t a7) \
	{ return ns_hook_common(idx, a0, a1, a2, a3, a4, a5, a6, a7); }
NS_HOOK_FN(ns_hook_setunicast, NS_H_SETUNICAST)
NS_HOOK_FN(ns_hook_attach, NS_H_ATTACH)
NS_HOOK_FN(ns_hook_detach, NS_H_DETACH)
NS_HOOK_FN(ns_hook_xmit, NS_H_XMIT)
NS_HOOK_FN(ns_hook_mcast, NS_H_MCAST)
NS_HOOK_FN(ns_hook_flush, NS_H_FLUSH)
NS_HOOK_FN(ns_hook_getlink, NS_H_GETLINK)
NS_HOOK_FN(ns_hook_getstats, NS_H_GETSTATS)
NS_HOOK_FN(ns_hook_getopt, NS_H_GETOPT)
NS_HOOK_FN(ns_hook_setopt, NS_H_SETOPT)
static void *const ns_hook_fns[NS_H_COUNT] = {
	(void *)ns_hook_setunicast, (void *)ns_hook_attach,
	(void *)ns_hook_detach, (void *)ns_hook_xmit,
	(void *)ns_hook_mcast, (void *)ns_hook_flush,
	(void *)ns_hook_getlink, (void *)ns_hook_getstats,
	(void *)ns_hook_getopt, (void *)ns_hook_setopt
};
// v45: boot PROBE ONLY. Resolve/log/walk; NO detours, NO XAM patch,
// NO callbacks. Activation delayed until after DHCP (below).
static void netstack_probe(void)
{
	if (ns_probed) return;
	ns_probed = true;
	aw_plugin_log("netstack: v2 probe (stage %u), PROBE ONLY (detours via delayed installer; activation only stage C after link gate)", (unsigned)g_ns_stage);
	breadcrumb_ex("netstack probe", true);
	HANDLE kernel = 0;
	if (XexGetModuleHandle("xboxkrnl.exe", &kernel) != 0) {
		aw_plugin_log("netstack: xboxkrnl.exe handle not found, netstack off");
		g_netstack_enabled = false;
		return;
	}
	uint32_t *targets = ns_targets;
	for (int i = 0; i < NS_H_COUNT; i++) {
		void *addr = 0;
		NTSTATUS st = XexGetProcedureAddress(kernel, ns_ordinals[i], &addr);
		targets[i] = (uint32_t)(uintptr_t)addr;
		aw_plugin_log("netstack: ordinal %u %s -> %s 0x%08X",
			(unsigned)ns_ordinals[i], ns_names[i],
			st >= 0 && addr ? "ok" : "MISSING", (unsigned)targets[i]);
		if (st >= 0 && ns_ptr_ok(targets[i])) {
			const uint32_t *w = (const uint32_t *)(uintptr_t)targets[i];
			aw_plugin_log("netstack: %s prologue %08X %08X %08X %08X",
				ns_names[i], (unsigned)w[0], (unsigned)w[1],
				(unsigned)w[2], (unsigned)w[3]);
			/* v53 preflight: relocate the real 17559 prologue
			 * into scratch; log branch targets + verdict
			 * before any detour is attempted. */
			{
				static uint32_t scratch[64];
				uint32_t used = 0; bool ok = true;
				for (int k = 0; k < 4 && ok; k++) {
					uint32_t bt;
					if (ns_branch_target(w[k], targets[i] + (uint32_t)(4 * k), &bt)) {
						aw_plugin_log("netstack: v2 %s prologue branch +%d -> 0x%08X%s",
							ns_names[i], k * 4, (unsigned)bt,
							(bt >= targets[i] && bt < targets[i] + 16) ? " INSIDE STOLEN RANGE" : "");
						if (bt >= targets[i] && bt < targets[i] + 16) ok = false;
					}
					uint32_t n = ok ? ns_relocate(scratch + used, w[k],
						targets[i] + (uint32_t)(4 * k)) : 0;
					if (!n || used + n + 4 > 64) ok = false;
					else used += n;
				}
				aw_plugin_log("netstack: v2 %s prologue relocatable %u trampoline_words %u",
					ns_names[i], (unsigned)ok, (unsigned)used);
			}
		} else {
			targets[i] = 0;
		}
	}
	if (ns_read_title_mac())
		aw_plugin_log("netstack: title MAC %02X:%02X:%02X:%02X:%02X:%02X (g_NicEmac+0x0C)",
			ns_title_mac[0], ns_title_mac[1], ns_title_mac[2],
			ns_title_mac[3], ns_title_mac[4], ns_title_mac[5]);
	else
		aw_plugin_log("netstack: title MAC at g_NicEmac+0x0C not valid yet");
	ns_walk_users("probe");
	netstack_log_status("probe - detours deferred until after DHCP");
}
// Called from netstack_poll once detours + link gate are ready.
// Installs detours one at a time (log+breadcrumb before each), claims
// interface bit only if essential hooks installed, then activates.
static void netstack_activate_after_dhcp(void)
{
	if (!g_netstack_enabled || g_ns_stage != 3)
		return; /* Stage A/B pass-through: never claim/activate */
	if (!ns_phone_fresh_now()) {
		aw_plugin_log("netstack: v2 stage C activation deferred: phone link gate not ready (lease/gateway/ping)");
		return;
	}
	{
		uint8_t title[6];
		if (!netstack_title_mac(title)) {
			aw_plugin_log("netstack: v2 stage C activation refused: no valid title MAC for translation");
			ns_activation_failed = true;
			return;
		}
	}
	if (ns_reverted) {
		aw_plugin_log("netstack: v2 activation refused: stage C auto-reverted this boot (pass-through latched, reboot to retry)");
		return;
	}
	if (g_ns_stage == 3 && ns_stagea_state != 3) {
		/* Never install all detours at once in Stage C: the
		 * delayed installer owns that; poll activates when
		 * install completes (DHCP already ready). */
		aw_plugin_log("netstack: v2 stage C activation deferred: detour install state %u next %u, link ready %u",
			(unsigned)ns_stagea_state, (unsigned)ns_stagea_next,
			(unsigned)g_ns_link_ready);
		netstack_log_status("stage C activation deferred");
		return;
	}
	if (!__sync_bool_compare_and_swap(&ns_activating, 0u, 1u))
		return; /* single-flight */
	if (!ns_probed) netstack_probe();
	if (!g_netstack_enabled) { ns_activating = 0; return; }
	if (g_netstack_active) {
		ns_activating = 0;
		netstack_set_link(true);
		return;
	}
	aw_plugin_log("netstack: v2 stage C activating (detours state %u, users %u)", (unsigned)ns_stagea_state, (unsigned)ns_user_count);
	breadcrumb_ex("netstack stage C activating", true);
	if (!ns_risky_begin("stageC-activate")) {
		aw_plugin_log("netstack: v2 activation refused by Gate1 (marker/thread), staying pass-through");
		netstack_log_status("activate refused Gate1");
		ns_activation_failed = true;
		ns_activating = 0;
		return;
	}
	uint32_t installed = 0;
	for (int i = 0; i < NS_H_COUNT; i++) {
		/* v4: activation never patches non-essential hooks.
		 * The delayed installer skips them in Stage C; this
		 * loop must not re-add Detach/Flush/etc. behind it. */
		if (!at_ns_stagec_hook_wanted((uint32_t)i))
			continue;
		/* Never reinstall a blacklisted detour at activation:
		 * it froze a previous boot; essential check below
		 * refuses activation if it was Xmit/Attach/GetLink. */
		bool blacklisted = false;
		for (uint32_t pos = 0; pos < NS_H_COUNT; pos++)
			if (at_ns_stagea_order[pos] == i &&
			    (ns_stagea_blacklist & (1u << pos)))
				blacklisted = true;
		if (blacklisted) {
			aw_plugin_log("netstack: v2 detour %s BLACKLISTED, not installing at activation", ns_names[i]);
			continue;
		}
		if (!ns_targets[i] || ns_hooks[i].installed) {
			if (ns_hooks[i].installed) installed++;
			continue;
		}
		aw_plugin_log("netstack: v2 installing detour %s target 0x%08X hook 0x%08X",
			ns_names[i], (unsigned)ns_targets[i], (unsigned)(uintptr_t)ns_hook_fns[i]);
		{ char bc[96]; aw_snprintf(bc,sizeof bc,"netstack detour %s",ns_names[i]); breadcrumb_ex(bc,true); }
		ns_crumb(NS_CRUMB_DETOUR_BEFORE, (uint16_t)i);
		if (ns_install_detour(i, ns_targets[i], (uint32_t)(uintptr_t)ns_hook_fns[i])) installed++;
		ns_crumb(NS_CRUMB_DETOUR_DONE, (uint16_t)i);
		aw_plugin_log("netstack: detour %s %s", ns_names[i], ns_hooks[i].installed ? "installed" : "SKIPPED");
	}
	g_netstack_installed = installed > 0;
	bool essential = ns_hooks[NS_H_XMIT].installed && ns_hooks[NS_H_ATTACH].installed && ns_hooks[NS_H_GETLINK].installed;
	aw_plugin_log("netstack: v2 detours installed %u essential %u",(unsigned)installed,(unsigned)essential);
	if (!essential) {
		aw_plugin_log("netstack: v2 essential hooks missing, NOT claiming/activating (pass-through only, marker clears after 60 s stable)");
		netstack_log_status("activate failed - essential missing");
		ns_activation_failed = true;
		ns_activating = 0;
		return;
	}
	volatile uint32_t *flags = (volatile uint32_t *)(uintptr_t)NS_XAM_NIC_FLAGS;
	uint32_t before = MmIsAddressValid((const void *)(uintptr_t)NS_XAM_NIC_FLAGS) ? *flags : 0xFFFFFFFFu;
	aw_plugin_log("netstack: v2 XAM flags before patch 0x%08X",(unsigned)before);
	ns_crumb(NS_CRUMB_XAM_BEFORE, 0);
	breadcrumb_ex("netstack XAM patch", true);
	{
		bool claim_ok = false;
		uint32_t want = at_ns_xam_claim(before, &claim_ok);
		if (claim_ok) {
			ns_xam_flags_before = before;
			*flags = want; ns_interface_claimed = true;
		aw_plugin_log("netstack: XAM NIC flags 0x%08X -> 0x%08X (UsbEnet bit claimed)",(unsigned)before,(unsigned)*flags);
		} else {
			aw_plugin_log("netstack: XAM NIC flags word 0x%08X does not look like interface bits, NOT patching",(unsigned)before);
		}
	}
	ns_crumb(NS_CRUMB_XAM_DONE, (uint16_t)ns_interface_claimed);
	ns_walk_users("activate");
	ns_nat_sync();
	{
		char tip[16], pip[16];
		ip_str(ns_nat.cfg.title_ip, tip);
		ip_str(conn_ip, pip);
		aw_plugin_log("netstack: v6 NAT identity title_ip %s phone_ip %s eth_up %u getlink_orig 0x%08X",
			tip, pip, (unsigned)ns_eth_up,
			(unsigned)ns_getlink_orig_ret);
	}
	g_netstack_active = true; g_link_active = false; ns_link_notified = false;
	/* Auto-revert clock arms in netstack_set_link at link-up. */
	netstack_log_status("stage C activated");
	breadcrumb_ex("netstack stage C ACTIVE, link notify", true);
	ns_crumb(NS_CRUMB_ACTIVE, 0);
	ns_activating = 0;
	netstack_set_link(true);
	aw_plugin_log("netstack: v2 stage C ACTIVE claimed %u link %u users %u (TX/RX forwarding counters in periodic status)",
		(unsigned)ns_interface_claimed, (unsigned)g_link_active,
		(unsigned)ns_user_count);
	netstack_log_status("active link notified");
}
// v53 Gate2 Stage A delayed install. v53 installed all 10 detours
// during plugin_main at boot and the console froze at boot (detours
// 10/10 in the log, then freeze; boot guard recovered next boot).
// So: boot path installs NOTHING for Stage A. A dedicated thread
// waits 60 s (Aurora/boot stable, Ethernet carrying traffic), then
// Gate1 RISKY marker, probe, and detours one-by-one 30 s apart,
// breadcrumb ring + log + stage file before AND after each detour,
// pure pass-through (no XAM patch, no activation, no link notify,
// no TX/RX interception, no title-MAC adoption). A freeze then
// names the exact detour last added (or the probe), and the marker
// makes the next boot strike/disable netstack instead of looping.
static void ns_thread_sleep_ms(uint32_t ms)
{
	while (ms) {
		uint32_t chunk = ms > 1000u ? 1000u : ms;
		int64_t d = -(int64_t)chunk * 10000LL; /* 100 ns units */
		KeDelayExecutionThread(0, 0, &d);
		ms -= chunk;
	}
}
static void ns_stagea_stage(const char *what, uint32_t idx)
{
	/* Stage file direct to home dir: breadcrumb_ex statics are
	 * plugin-thread state; this runs on the installer thread. */
	char buf[160];
	int n = aw_snprintf(buf, sizeof buf,
		"%s netstack stage %c %s %u/%u %s\n",
		AT_VERSION, ns_stage_letter(), what, (unsigned)(idx + 1u),
		(unsigned)NS_H_COUNT,
		idx < (uint32_t)NS_H_COUNT ? ns_names[at_ns_stagea_order[idx]] : "done");
	if (n > 0)
		aw_write_file_home_once("anytether_stage.txt", buf, (uint32_t)n);
}
static void netstack_stagea_install_delayed(void)
{
	ns_stagea_state = 2;
	if (!ns_risky_begin(g_ns_stage == 3 ? "stageC-delayed-install" : g_ns_stage == 2 ? "stageB-delayed-install" : "stageA-delayed-install")) {
		aw_plugin_log("netstack: v2 stage %c refused by Gate1 (marker/thread), no detours", ns_stage_letter());
		ns_stagea_state = 4;
		return;
	}
	ns_crumb(NS_CRUMB_STAGEA, 0);
	aw_plugin_log("netstack: v4 STAGE %c delayed detour install starting (%s%s)", ns_stage_letter(), g_ns_stage == 3 ? "30 s settle + title stable, essential hooks only" : "60 s settle done", g_ns_stage == 3 ? ", activation after DHCP+install" : ", pass-through, no behaviour change");
	ns_stagea_stage("probing before detour", 0);
	if (!ns_probed)
		netstack_probe();
	if (!g_netstack_enabled) {
		aw_plugin_log("netstack: v2 stage %c probe disabled netstack, no detours", ns_stage_letter());
		ns_stagea_state = 4;
		return;
	}
	uint32_t installed = 0;
	ns_detour_state_read();
	aw_plugin_log("netstack: v2 stage %c progress blacklist 0x%03X done 0x%03X (order positions, quiet first)",
		ns_stage_letter(),
		(unsigned)ns_stagea_blacklist, (unsigned)ns_stagea_done);
	/* v4 Stage C: only Attach/GetLinkState/Xmit, in that order.
	 * Stage A/B keep the full 10-hook diagnostic map. Positions
	 * still index the persisted done/blacklist masks. */
	uint32_t seq_count = g_ns_stage == 3 ? AT_NS_STAGEC_HOOK_COUNT
					     : (uint32_t)NS_H_COUNT;
	for (uint32_t seq = 0; seq < seq_count; seq++) {
		uint32_t pos = g_ns_stage == 3 ? at_ns_stagec_order[seq]
					       : seq;
		int i = at_ns_stagea_order[pos];
		ns_stagea_next = pos;
		if (ns_stagea_blacklist & (1u << pos)) {
			aw_plugin_log("netstack: v2 stage %c detour %u/%u %s BLACKLISTED (froze a previous boot), skipping",
				ns_stage_letter(),
				(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i]);
			continue;
		}
		bool proven = (ns_stagea_done & (1u << pos)) != 0;
		uint32_t observe_ms = proven ?
			(g_ns_stage == 3 ? AT_NS_STAGEC_FAST_MS
					 : AT_NS_STAGEA_FAST_MS) :
			AT_NS_STAGEA_STEP_MS;
		if (proven)
			aw_plugin_log("netstack: v4 stage %c detour %u/%u %s proven a previous boot, reinstalling (%u ms observe)",
				ns_stage_letter(),
				(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i],
				(unsigned)observe_ms);
		if (aw_file_exists("anytether_disable.txt")) {
			aw_plugin_log("netstack: v2 stage %c aborted by disable flag before detour %u %s (%u installed, staying resident)",
				ns_stage_letter(),
				(unsigned)(pos + 1), ns_names[i], (unsigned)installed);
			g_netstack_installed = installed > 0;
			ns_stagea_state = 4;
			return;
		}
		if (!ns_targets[i] || ns_hooks[i].installed) {
			if (ns_hooks[i].installed)
				installed++;
			aw_plugin_log("netstack: v2 stage %c detour %u/%u %s %s",
				ns_stage_letter(),
				(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i],
				ns_hooks[i].installed ? "already installed" : "SKIPPED no target");
			ns_stagea_done |= 1u << pos;
			ns_detour_state_write();
			ns_crumb(NS_CRUMB_DETOUR_DONE, (uint16_t)i);
			ns_stagea_stage("skipped detour", pos);
			continue;
		}
		/* In-flight marker persisted BEFORE the patch: a freeze
		 * during install or the 30 s observe blacklists this
		 * position next boot and continues at pos+1. */
		ns_stagea_inflight = pos;
		if (!ns_detour_state_write()) {
			aw_plugin_log("netstack: v2 stage %c in-flight marker write FAILED before detour %u %s, refusing",
				ns_stage_letter(),
				(unsigned)(pos + 1), ns_names[i]);
			ns_stagea_inflight = AT_NS_STAGEA_NONE;
			ns_stagea_state = 4;
			return;
		}
		aw_plugin_log("netstack: v2 stage %c installing detour %u/%u %s target 0x%08X hook 0x%08X (in-flight persisted)",
			ns_stage_letter(),
			(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i],
			(unsigned)ns_targets[i],
			(unsigned)(uintptr_t)ns_hook_fns[i]);
		ns_crumb(NS_CRUMB_DETOUR_BEFORE, (uint16_t)i);
		ns_crumb_flush_once(); /* freeze point on disk pre-step */
		ns_stagea_stage("installing detour", pos);
		if (ns_install_detour(i, ns_targets[i],
		    (uint32_t)(uintptr_t)ns_hook_fns[i]))
			installed++;
		g_netstack_installed = installed > 0;
		ns_crumb(NS_CRUMB_DETOUR_DONE, (uint16_t)i);
		ns_crumb_flush_once();
		aw_plugin_log("netstack: v4 stage %c detour %u/%u %s %s, observing %u ms",
			ns_stage_letter(),
			(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i],
			ns_hooks[i].installed ? "installed" : "SKIPPED",
			(unsigned)observe_ms);
		ns_stagea_stage("installed detour, observing", pos);
		/* Observe with in-flight still set: if Aurora/XNet
		 * calls the new hook and freezes, next boot blacklists
		 * this detour, not the next one. */
		ns_thread_sleep_ms(observe_ms);
		ns_stagea_inflight = AT_NS_STAGEA_NONE;
		ns_stagea_done |= 1u << pos;
		ns_detour_state_write();
		aw_plugin_log("netstack: v4 stage %c detour %u/%u %s proven %u ms (done 0x%03X blacklist 0x%03X)",
			ns_stage_letter(),
			(unsigned)(pos + 1), (unsigned)NS_H_COUNT, ns_names[i],
			(unsigned)observe_ms,
			(unsigned)ns_stagea_done, (unsigned)ns_stagea_blacklist);
		/* v53: counts after every observe - installed is not
		 * exercised. A detour with count 0 was never called,
		 * so its pass says nothing about its trampoline; a
		 * freeze after this line with count>0 names a hook
		 * that fired, not just the last one installed. */
		netstack_log_status(g_ns_stage == 3 ? "stage C detour proven" : g_ns_stage == 2 ? "stage B detour proven" : "stage A detour proven");
	}
	ns_stagea_next = NS_H_COUNT;
	g_netstack_installed = installed > 0;
	aw_plugin_log("netstack: v4 stage %c detours installed %u/%u, active %u claimed %u dhcp %u%s",
		ns_stage_letter(),
		(unsigned)installed, (unsigned)seq_count,
		(unsigned)g_netstack_active, (unsigned)ns_interface_claimed,
		(unsigned)g_ns_link_ready,
		g_ns_stage == 3 ? " (poll activates when link gate ready)" :
			" (both must stay 0)");
	ns_stagea_stage("install complete", NS_H_COUNT - 1u);
	ns_walk_users(g_ns_stage == 3 ? "stage C install" : g_ns_stage == 2 ? "stage B install" : "stage A install");
	netstack_log_status(g_ns_stage == 3 ? "stage C installed" : g_ns_stage == 2 ? "stage B installed (pass-through, mirror arms after lease)" : "stage A installed");
	ns_stagea_state = 3;
}
static uint32_t ns_stagea_thread(void *context)
{
	(void)context;
	if (g_ns_stage == 3) {
		/* v4 safer Stage C: no detour patching while Aurora
		 * is still loading/profile-caching. Wait for a 30 s
		 * minimum settle AND the running title handle stable
		 * for 10 s (90 s cap if the title signal is missing),
		 * then install only Attach/GetLinkState/Xmit. */
		aw_plugin_log("netstack: v4 stage C scheduled: essential detours after 30 s settle + title stable 10 s (90 s cap), activation after DHCP+install");
		ns_stagea_stage("waiting settle/title before detour", 0);
		HANDLE kernel = 0;
		if (XexGetModuleHandle("xboxkrnl.exe", &kernel) == 0) {
			void *p = 0;
			XexGetProcedureAddress(kernel, 403, &p);
			if (p && MmIsAddressValid(p))
				ns_title_handle = (HANDLE *)p;
		}
		aw_plugin_log("netstack: v4 stage C title handle %s",
			ns_title_handle ? "ok" : "missing (90 s cap applies)");
		HANDLE seen = ns_title_handle ? *ns_title_handle : 0;
		ns_title_stable_ms = 0;
		uint32_t waited_s = 0;
		while (!at_ns_stagec_install_due(ns_stagea_start_tick,
						 ns_tick_ms(),
						 ns_title_stable_ms)) {
			if (aw_file_exists("anytether_disable.txt")) {
				aw_plugin_log("netstack: v4 stage C cancelled by disable flag during settle wait, no detours");
				ns_stagea_state = 4;
				return 0;
			}
			ns_thread_sleep_ms(1000);
			waited_s++;
			HANDLE now = ns_title_handle ? *ns_title_handle : 0;
			if (now && now == seen)
				ns_title_stable_ms += 1000;
			else {
				seen = now;
				ns_title_stable_ms = 0;
			}
			if (waited_s % 15u == 0u)
				aw_plugin_log("netstack: v4 stage C waiting: elapsed %u ms title_stable %u ms",
					(unsigned)(ns_tick_ms() - ns_stagea_start_tick),
					(unsigned)ns_title_stable_ms);
		}
		aw_plugin_log("netstack: v4 stage C settle done: elapsed %u ms title_stable %u ms",
			(unsigned)(ns_tick_ms() - ns_stagea_start_tick),
			(unsigned)ns_title_stable_ms);
	} else {
		aw_plugin_log("netstack: v2 stage %c scheduled: detours in 60 s (Aurora settle), then one-by-one quiet first 30 s apart, pass-through", ns_stage_letter());
		ns_stagea_stage("waiting 60 s before detour", 0);
		while (!at_ns_stage_due(g_ns_stage, ns_stagea_start_tick, ns_tick_ms())) {
			if (aw_file_exists("anytether_disable.txt")) {
				aw_plugin_log("netstack: v2 stage %c cancelled by disable flag during 60 s wait, no detours", ns_stage_letter());
				ns_stagea_state = 4;
				return 0;
			}
			ns_thread_sleep_ms(1000);
		}
	}
	netstack_stagea_install_delayed();
	return 0;
}
/* Called from plugin_main for Stage A/B/C: schedule only, install
 * nothing at boot. Fail-closed: no thread, no detours. */
static void netstack_stagea_install(void)
{
	if ((g_ns_stage < 1 || g_ns_stage > 3) || !g_netstack_enabled)
		return;
	if (!__sync_bool_compare_and_swap(&ns_stagea_state, 0, 1)) {
		aw_plugin_log("netstack: v2 stage %c already scheduled state %u, not scheduling twice",
			ns_stage_letter(), (unsigned)ns_stagea_state);
		return;
	}
	ns_stagea_start_tick = ns_tick_ms();
	HANDLE thread = 0;
	uint32_t thread_id = 0;
	uint32_t flags = 0x2u | ((1u << 5) << 24); /* HW5, as flush thread */
	NTSTATUS st = ExCreateThread(&thread, 32u * 1024u, &thread_id,
		0, (void *)ns_stagea_thread, 0, flags);
	if (st < 0) {
		aw_plugin_log("netstack: v2 stage %c thread create FAILED 0x%08X, no detours",
			ns_stage_letter(), (unsigned)st);
		ns_stagea_state = 4;
		return;
	}
	(void)NtClose(thread);
}

/* Counters for alive/stage files (plugin thread only). */
static void ns_counters_str(char *buf, uint32_t cap)
{
	uint32_t installed = 0, exercised = 0;
	for (int i = 0; i < NS_H_COUNT; i++) {
		if (ns_hooks[i].installed)
			installed++;
		if (ns_hooks[i].count)
			exercised++;
	}
	aw_snprintf(buf, cap,
		"ns_stage=%u ns_state=%u detours=%u/%u exercised=%u mirror_seen=%u mirror_queued=%u mirror_skips=%u ns_rx=%u ns_tx=%u verified=%u reverted=%u active=%u link=%u",
		(unsigned)g_ns_stage, (unsigned)ns_stagea_state,
		(unsigned)installed, (unsigned)NS_H_COUNT,
		(unsigned)exercised, (unsigned)ns_mirror_seen,
		(unsigned)ns_stageb_mirror_queued,
		(unsigned)(ns_mirror_skip_arp + ns_mirror_skip_dhcp +
			   ns_mirror_skip_notworthy +
			   ns_mirror_skip_no_frame + ns_mirror_skip_queue +
			   ns_stageb_mirror_capped),
		(unsigned)ns_rx_delivered, (unsigned)ns_tx_sent,
		(unsigned)ns_verified_inbound, (unsigned)ns_reverted,
		(unsigned)g_netstack_active, (unsigned)g_link_active);
}
/* Session ended (phone removed / disable): link down to XNet,
 * hooks stay installed pass-through, claim stays. Replug +
 * CONNECTED + ping re-links via netstack_poll. */
static void netstack_on_session_end(void)
{
	g_ns_link_ready = false;
	ns_reset_log_caps();
	for (int i = 0; i < NS_TX_SLOTS; i++)
		if (__sync_bool_compare_and_swap(&ns_tx[i].state, 2, 0))
			ns_tx_flushed++;
	if (ns_nat_inited) at_nat_session_end(&ns_nat);
	ns_verified_inbound = false;
	ns_inbound_seen = false;
	ns_revert_released = false;
	ns_revert_extended = false;
	ns_notify_pending_count = 0;
	ns_ext_snap_tx = ns_tx_data_sent;
	ns_ext_snap_rx = ns_rx_data_delivered_shell;
	ns_link_cycle_up_at_ms = 0;
	if (g_netstack_enabled && g_netstack_active && g_link_active) {
		aw_plugin_log("netstack: v2 session ended while stage C active, link down (pass-through until replug)");
		netstack_set_link(false);
	}
}
// With detours installed (or the delayed installer still running)
// the kernel/XNet may call into this plugin at any time, so
// returning from plugin_main (unload) would leave jumps into
// unmapped memory / a thread in unmapped code. Park resident
// instead; reboot to remove.
static void netstack_park_if_installed(void)
{
	while (ns_stagea_state == 1 || ns_stagea_state == 2) {
		aw_plugin_log("netstack: disable requested but v2 stage installer state %u next %u; waiting for it to finish",
			(unsigned)ns_stagea_state, (unsigned)ns_stagea_next);
		int64_t d = -100000000LL; /* 10 s */
		KeDelayExecutionThread(0, 0, &d);
		g_ms += 10000;
		netstack_poll();
	}
	if (!g_netstack_installed && !ns_interface_claimed)
		return;
	aw_plugin_log("netstack: disable requested but detours/interface claim are live; staying resident (reboot to unload)");
	for (;;) {
		int64_t d = -100000000LL; /* 10 s */
		KeDelayExecutionThread(0, 0, &d);
		g_ms += 10000;
		netstack_poll();
	}
}
/* One RNDIS control command: SEND_ENCAPSULATED_COMMAND, then poll
 * GET_ENCAPSULATED_RESPONSE (interrupt notification is logged but
 * polling is the reliable path; Android gadgets may stall GET until
 * a response exists -- EP0 stalls clear on the next setup packet).
 * INDICATE_STATUS and device KEEPALIVE are handled inline. On a
 * matching completion, returns its length in ctrl_resp, else 0. */
static uint32_t rndis_command(uint32_t gen, const uint8_t *msg,
			      uint32_t msg_len, uint32_t expect_type,
			      uint32_t request_id)
{
	uint32_t status = 0, length = 0;
	if (!control_xfer(gen, 0x21, RNDIS_CDC_SEND_ENCAPSULATED_COMMAND, 0,
			  layout.control_interface, (void *)msg, msg_len,
			  2000, &status, &length)) {
		aw_plugin_log("rndis: SEND_ENCAPSULATED type %u failed status 0x%08X",
			      (unsigned)expect_type, (unsigned)status);
		return 0;
	}
	uint32_t waited = 0;
	bool stall_logged = false;
	while (waited < 5000 && session_alive(gen)) {
		memset(ctrl_resp, 0, sizeof ctrl_resp);
		bool ok = control_xfer(gen, 0xA1,
				       RNDIS_CDC_GET_ENCAPSULATED_RESPONSE, 0,
				       layout.control_interface, ctrl_resp,
				       RNDIS_CONTROL_BUFFER_BYTES, 1000,
				       &status, &length);
		if (ok && length >= 8) {
			uint32_t indicate_status;
			if (rndis_parse_indicate_status(ctrl_resp, length,
							&indicate_status)) {
				aw_plugin_log("rndis: INDICATE_STATUS 0x%08X",
					      (unsigned)indicate_status);
			} else {
				RndisControlHeader h;
				if (rndis_parse_control_header(ctrl_resp,
							       length, &h)) {
					if (h.msg_type == RNDIS_MSG_KEEPALIVE) {
						aw_plugin_log("rndis: device KEEPALIVE id %u, answering",
							      (unsigned)h.request_id);
						uint8_t ans[16];
						uint32_t an = rndis_build_keepalive_complete(
							ans, sizeof ans,
							h.request_id, 0);
						uint32_t st2;
						control_xfer(gen, 0x21, 0, 0,
							     layout.control_interface,
							     ans, an, 1000,
							     &st2, NULL);
					} else if (h.msg_type ==
						   (expect_type |
						    RNDIS_MSG_COMPLETION) &&
						   h.request_id == request_id) {
						return length;
					} else {
						aw_plugin_log("rndis: unexpected response type 0x%08X id %u (want type %u id %u)",
							      (unsigned)h.msg_type,
							      (unsigned)h.request_id,
							      (unsigned)expect_type,
							      (unsigned)request_id);
					}
				} else {
					aw_plugin_log("rndis: unparsable response len %u type 0x%08X msglen %u",
						      (unsigned)length,
						      (unsigned)rndis_get_le32(ctrl_resp),
						      (unsigned)rndis_get_le32(ctrl_resp + 4));
				}
			}
		} else if (!stall_logged) {
			stall_logged = true;
			aw_plugin_log("rndis: GET_ENCAPSULATED not ready (ok %u status 0x%08X len %u), polling",
				      (unsigned)ok, (unsigned)status,
				      (unsigned)length);
		}
		if (ctrl_dead)
			return 0;
		sleep_ms(50);
		waited += 50;
	}
	aw_plugin_log("rndis: command type %u id %u timed out after %u ms",
		      (unsigned)expect_type, (unsigned)request_id,
		      (unsigned)waited);
	return 0;
}

static void log_descriptors(uint32_t total)
{
	/* Thread-context walk for the log: every interface + endpoint,
	 * so the first console log shows the A15's exact layout. */
	uint32_t off = config_buffer[0];
	int32_t cur_iface = -1;
	while (off + 2 <= total && off + 2 <= CONFIG_BUFFER_BYTES) {
		uint8_t dlen = config_buffer[off];
		uint8_t dtype = config_buffer[off + 1];
		if (dlen < 2 || off + dlen > CONFIG_BUFFER_BYTES)
			break;
		const uint8_t *d = config_buffer + off;
		if (dtype == 4 && dlen >= 9) {
			cur_iface = d[2];
			aw_plugin_log("usb: iface %u alt %u eps %u class %02X/%02X/%02X%s",
				      (unsigned)d[2], (unsigned)d[3],
				      (unsigned)d[4], (unsigned)d[5],
				      (unsigned)d[6], (unsigned)d[7],
				      rndis_is_control_class(d[5], d[6], d[7]) ?
					      " RNDIS-CONTROL" : "");
		} else if (dtype == 5 && dlen >= 7) {
			aw_plugin_log("usb:   iface %d ep 0x%02X attr %u maxpacket %u interval %u",
				      (int)cur_iface, (unsigned)d[2],
				      (unsigned)(d[3] & 3),
				      (unsigned)(le16(d + 4) & 0x7FF),
				      (unsigned)d[6]);
		} else if (dtype == 11 && dlen >= 8) {
			aw_plugin_log("usb: IAD first %u count %u class %02X/%02X/%02X",
				      (unsigned)d[2], (unsigned)d[3],
				      (unsigned)d[4], (unsigned)d[5],
				      (unsigned)d[6]);
		}
		off += dlen;
	}
}

/* Boot guard (content-based, AnyWiFi v50 lesson: delete does not
 * stick, so state lives in file content). */
static uint32_t guard_strikes;
static void guard_write(bool unclean)
{
	char buf[96];
	int n = aw_snprintf(buf, sizeof buf, "strikes=%u unclean=%u\n",
			    (unsigned)guard_strikes, (unsigned)unclean);
	if (n > 0)
		aw_write_file_home("anytether_guard.txt", buf, (uint32_t)n);
}
static bool guard_boot(void)
{
	char buf[96];
	uint32_t n = aw_read_file("anytether_guard.txt", buf, sizeof buf - 1);
	buf[n] = '\0';
	guard_strikes = 0;
	bool unclean = false;
	for (uint32_t i = 0; i + 8 < n; i++) {
		if (!strncmp(buf + i, "strikes=", 8))
			guard_strikes = (uint32_t)(buf[i + 8] - '0');
		if (!strncmp(buf + i, "unclean=1", 9))
			unclean = true;
	}
	if (unclean)
		guard_strikes++;
	aw_plugin_log("guard: strikes %u prev_unclean %u",
		      (unsigned)guard_strikes, (unsigned)unclean);
	if (guard_strikes >= 2) {
		breadcrumb_ex("SAFE MODE - 2 unclean sessions; delete anytether_guard.txt to retry", true);
		return false;
	}
	guard_write(false);
	return true;
}

static void park_until_remove(uint32_t gen, const char *why)
{
	aw_plugin_log("session: parked (%s) until phone unplugged/re-enumerates or disable flag", why);
	uint32_t hb = 0;
	while (session_alive(gen)) {
		sleep_ms(250);
		if (g_netstack_enabled)
			netstack_poll();
		if (++hb % 40 == 0) {
			char mbuf[320], nsbuf[192];
			ns_counters_str(nsbuf, sizeof nsbuf);
			aw_snprintf(mbuf, sizeof mbuf,
				    "%s alive heartbeat=%u present=1 parked=%s %s\n",
				    AT_VERSION, (unsigned)hb, why, nsbuf);
			aw_write_file("anytether_plugin_alive.txt", mbuf,
				      strlen(mbuf));
		}
	}
}

static bool open_ep_tracked(uint32_t gen, uint8_t addr, uint8_t type,
			    uint16_t maxpacket, uint32_t *ep_out,
			    const char *what)
{
	(void)gen;
	*ep_out = 0;
	uint32_t st = aw_usbd_open_ep(device_handle, addr, type, maxpacket,
				      ep_out);
	aw_plugin_log("usb: open %s ep 0x%02X type %u maxpacket %u -> status 0x%08X handle 0x%08X",
		      what, (unsigned)addr, (unsigned)type,
		      (unsigned)maxpacket, (unsigned)st, (unsigned)*ep_out);
	if ((int32_t)st < 0 || !*ep_out)
		return false;
	aw_ep_track(*ep_out);
	return true;
}

static void run_session(uint32_t gen)
{
	tx_gen = gen;
	ctrl_dead = false;
	tx_dead = false;
	dhcp_mask = dhcp_dns = dhcp_lease_s = 0;
	gw_mac_known = false;
	memset(gw_mac, 0, sizeof gw_mac);
	arp_reply_pending = false;
	ping_replies = 0; ping_seen = false; ping_last_ms = 0;
	dhcp_ack_seen = false; dhcp_ack_ms = 0;
	ep_bulk_in = ep_bulk_out = ep_interrupt = 0;
	dhcp_state = 0;
	conn_ip = dhcp_gateway = dhcp_server = 0;
	gw_mac_known = false;
	ping_replies = 0; ping_seen = false; ping_last_ms = 0;
	dhcp_ack_seen = false; dhcp_ack_ms = 0;
	rx_frames = rx_bytes = 0;
	arp_req_seen = 0;
	g_ns_link_ready = false;
	aw_snprintf(plug_layout, sizeof plug_layout, "none");
	guard_write(true); /* unclean until CONNECTED */

	/* Wait for the DPC config chain. */
	uint32_t waited = 0;
	while (!config_done && session_alive(gen) && waited < 5000) {
		sleep_ms(10);
		waited += 10;
	}
	plug_speed = session_alive(gen) ? aw_usbd_get_speed(device_handle) : 0;
	aw_plugin_log("session: gen %u vid %04X pid %04X class %02X/%02X/%02X candidate type %u class %06X speed %u config_done %u status 0x%08X total %u value %u",
		      (unsigned)gen, (unsigned)seen_vid, (unsigned)seen_pid,
		      (unsigned)(seen_class >> 16),
		      (unsigned)((seen_class >> 8) & 0xFF),
		      (unsigned)(seen_class & 0xFF),
		      (unsigned)candidate_type, (unsigned)candidate_class,
		      (unsigned)plug_speed, (unsigned)config_done,
		      (unsigned)config_status, (unsigned)config_total,
		      (unsigned)config_value);
	if (!session_alive(gen)) {
		plug_record("removed-before-config");
		return;
	}
	if (!config_done || config_total < 9) {
		breadcrumb_ex("USB config failed - unplug phone, plug again", true);
		plug_record("config-fail");
		netstack_on_session_end();
		park_until_remove(gen, "config-fail");
		return;
	}
	uint32_t total = config_total;
	if (total > CONFIG_BUFFER_BYTES) {
		aw_plugin_log("usb: config total %u > buffer %u, truncated walk",
			      (unsigned)total, (unsigned)CONFIG_BUFFER_BYTES);
		total = CONFIG_BUFFER_BYTES;
	}
	log_descriptors(total);
	if (!rndis_parse_config_descriptor(config_buffer, total, &layout)) {
		breadcrumb_ex("No RNDIS - on phone enable USB tethering (Settings > Connections > Mobile Hotspot and Tethering)", true);
		plug_record("no-rndis");
		netstack_on_session_end();
		park_until_remove(gen, "no-rndis");
		return;
	}
	aw_snprintf(plug_layout, sizeof plug_layout,
		    "ctrl%d(%02X/%02X/%02X,int%02X) data%d(in%02X/%u,out%02X/%u)",
		    (int)layout.control_interface, layout.control_class,
		    layout.control_subclass, layout.control_protocol,
		    layout.interrupt_in_addr, (int)layout.data_interface,
		    layout.bulk_in_addr, (unsigned)layout.bulk_in_maxpacket,
		    layout.bulk_out_addr,
		    (unsigned)layout.bulk_out_maxpacket);
	aw_plugin_log("rndis: layout %s", plug_layout);
	breadcrumb("RNDIS found - opening endpoints");

	if (!open_ep_tracked(gen, layout.bulk_in_addr, 2,
			     layout.bulk_in_maxpacket, &ep_bulk_in, "bulk IN") ||
	    !open_ep_tracked(gen, layout.bulk_out_addr, 2,
			     layout.bulk_out_maxpacket, &ep_bulk_out,
			     "bulk OUT")) {
		breadcrumb_ex("Endpoint open failed - send log", true);
		plug_record("ep-open-fail");
		netstack_on_session_end();
		park_until_remove(gen, "ep-open-fail");
		return;
	}
	if (layout.interrupt_in_addr) {
		if (!open_ep_tracked(gen, layout.interrupt_in_addr, 3,
				     layout.interrupt_in_maxpacket ?
					     layout.interrupt_in_maxpacket : 16,
				     &ep_interrupt, "interrupt IN"))
			aw_plugin_log("usb: interrupt endpoint unavailable, polling control responses only");
	} else {
		aw_plugin_log("usb: no interrupt endpoint in descriptors, polling only");
	}
	if (ep_interrupt)
		queue_interrupt();
	queue_bulk_in();

	/* RNDIS INITIALIZE. */
	uint32_t id = next_request_id++;
	uint32_t n = rndis_build_initialize(ctrl_buf, sizeof ctrl_buf, id,
					    RNDIS_MAX_TRANSFER_OFFER);
	uint32_t rlen = rndis_command(gen, ctrl_buf, n, RNDIS_MSG_INITIALIZE,
				      id);
	RndisInitializeComplete ic;
	if (!rlen || !rndis_parse_initialize_complete(ctrl_resp, rlen, id,
						      &ic) ||
	    ic.status != 0) {
		aw_plugin_log("rndis: INITIALIZE failed rlen %u status 0x%08X",
			      (unsigned)rlen,
			      rlen >= 16 ? (unsigned)rndis_get_le32(ctrl_resp + 12) : 0);
		breadcrumb_ex("RNDIS init failed - toggle USB tethering off/on", true);
		plug_record("rndis-init-fail");
		netstack_on_session_end();
		park_until_remove(gen, "rndis-init-fail");
		return;
	}
	aw_plugin_log("rndis: INITIALIZE ok version %u.%u medium %u max_packets %u max_transfer %u alignment %u",
		      (unsigned)ic.major_version, (unsigned)ic.minor_version,
		      (unsigned)ic.medium,
		      (unsigned)ic.max_packets_per_message,
		      (unsigned)ic.max_transfer_size,
		      (unsigned)ic.packet_alignment_factor);
	breadcrumb("RNDIS init ok - querying MAC");

	/* QUERY permanent address, fall back to current address. */
	bool mac_ok = false;
	for (int attempt = 0; attempt < 2 && !mac_ok; attempt++) {
		uint32_t oid = attempt == 0 ?
			RNDIS_OID_802_3_PERMANENT_ADDRESS :
			RNDIS_OID_802_3_CURRENT_ADDRESS;
		id = next_request_id++;
		n = rndis_build_query(ctrl_buf, sizeof ctrl_buf, id, oid);
		rlen = rndis_command(gen, ctrl_buf, n, RNDIS_MSG_QUERY, id);
		uint32_t status;
		const uint8_t *info;
		uint32_t ilen;
		if (rlen && rndis_parse_query_complete(ctrl_resp, rlen, id,
						       &status, &info, &ilen) &&
		    status == 0 && ilen >= 6) {
			memcpy(our_mac, info, 6);
			mac_ok = true;
			aw_plugin_log("rndis: MAC %02X:%02X:%02X:%02X:%02X:%02X (oid 0x%08X)",
				      our_mac[0], our_mac[1], our_mac[2],
				      our_mac[3], our_mac[4], our_mac[5],
				      (unsigned)oid);
		} else {
			aw_plugin_log("rndis: QUERY oid 0x%08X failed rlen %u",
				      (unsigned)oid, (unsigned)rlen);
		}
	}
	if (!mac_ok) {
		breadcrumb_ex("RNDIS MAC query failed - send log", true);
		plug_record("mac-query-fail");
		netstack_on_session_end();
		park_until_remove(gen, "mac-query-fail");
		return;
	}

	/* SET packet filter: data starts flowing after this. */
	id = next_request_id++;
	n = rndis_build_set_u32(ctrl_buf, sizeof ctrl_buf, id,
				RNDIS_OID_GEN_CURRENT_PACKET_FILTER,
				RNDIS_DEFAULT_FILTER);
	rlen = rndis_command(gen, ctrl_buf, n, RNDIS_MSG_SET, id);
	uint32_t set_status = 0xFFFFFFFFu;
	if (!rlen || !rndis_parse_status_complete(ctrl_resp, rlen,
						  RNDIS_MSG_SET, id,
						  &set_status) ||
	    set_status != 0) {
		aw_plugin_log("rndis: SET filter failed rlen %u status 0x%08X",
			      (unsigned)rlen, (unsigned)set_status);
		breadcrumb_ex("RNDIS filter set failed - send log", true);
		plug_record("set-filter-fail");
		netstack_on_session_end();
		park_until_remove(gen, "set-filter-fail");
		return;
	}
	aw_plugin_log("rndis: packet filter 0x%02X set, data path open",
		      (unsigned)RNDIS_DEFAULT_FILTER);
	breadcrumb("RNDIS ready - DHCP");

	/* DHCP DISCOVER/OFFER/REQUEST/ACK over bulk. */
	dhcp_xid = 0xA7200000u ^ (gen << 8) ^ g_ms ^
		   ((uint32_t)our_mac[4] << 8) ^ our_mac[5];
	uint8_t frame[512];
	bool dhcp_ok = false;
	for (int attempt = 0; attempt < 5 && !dhcp_ok && session_alive(gen);
	     attempt++) {
		dhcp_state = 1;
		n = eth_build_dhcp(frame, sizeof frame, our_mac, dhcp_xid, 1,
				   0, 0);
		aw_plugin_log("dhcp: DISCOVER attempt %d xid 0x%08X",
			      attempt + 1, (unsigned)dhcp_xid);
		if (!tx_eth(frame, n))
			break;
		uint32_t w = 0;
		while (dhcp_state == 1 && w < 2000 && pump(gen, 50))
			w += 50;
		if (dhcp_state != 2)
			continue;
		dhcp_state = 3;
		n = eth_build_dhcp(frame, sizeof frame, our_mac, dhcp_xid, 3,
				   conn_ip, dhcp_server);
		aw_plugin_log("dhcp: REQUEST attempt %d", attempt + 1);
		if (!tx_eth(frame, n))
			break;
		w = 0;
		while (dhcp_state == 3 && w < 2000 && pump(gen, 50))
			w += 50;
		dhcp_ok = dhcp_state == 4;
	}
	if (!session_alive(gen)) {
		plug_record("removed-during-dhcp");
		return;
	}
	if (!dhcp_ok) {
		breadcrumb_ex("DHCP failed - is mobile data/Wi-Fi on phone on? Toggle tethering", true);
		plug_record("dhcp-fail");
		netstack_on_session_end();
		park_until_remove(gen, "dhcp-fail");
		return;
	}
	char ip_s[16], gw_s[16], dns_s[16];
	ip_str(conn_ip, ip_s);
	ip_str(dhcp_gateway, gw_s);
	ip_str(dhcp_dns, dns_s);
	aw_plugin_log("dhcp: ACK ip %s gw %s dns %s lease %u",
		      ip_s, gw_s, dns_s, (unsigned)dhcp_lease_s);
	dhcp_renew_at_ms = g_ms + (dhcp_lease_s ? eth_clamp_lease(dhcp_lease_s) * 500u : 60000u);

	/* Gratuitous ARP + ARP the gateway + ping it x4. */
	n = eth_build_arp_gratuitous(frame, sizeof frame, our_mac, conn_ip);
	tx_eth(frame, n);
	uint32_t target = dhcp_gateway ? dhcp_gateway : dhcp_server;
	for (int attempt = 0; attempt < 4 && !gw_mac_known &&
	     session_alive(gen); attempt++) {
		n = eth_build_arp_request(frame, sizeof frame, our_mac,
					  conn_ip, target);
		tx_eth(frame, n);
		pump(gen, 500);
	}
	if (gw_mac_known) {
		for (uint16_t seq = 1; seq <= 4 && session_alive(gen); seq++) {
			n = eth_build_icmp_echo(frame, sizeof frame, our_mac,
						gw_mac, conn_ip, target,
						ping_id, seq);
			aw_plugin_log("ping: echo %u to %s", (unsigned)seq,
				      gw_s);
			tx_eth(frame, n);
			pump(gen, 1000);
		}
	} else {
		aw_plugin_log("arp: gateway never replied (DHCP worked, ping skipped)");
	}

	{
		char stage[128];
		aw_snprintf(stage, sizeof stage,
			    "CONNECTED ip %s gw %s mac %02X:%02X:%02X:%02X:%02X:%02X ping %u/4",
			    ip_s, gw_s, our_mac[0], our_mac[1], our_mac[2],
			    our_mac[3], our_mac[4], our_mac[5],
			    (unsigned)ping_replies);
		breadcrumb_ex(stage, true);
	}
	guard_strikes = 0;
	guard_write(false); /* clean: CONNECTED reached */
	if (g_netstack_enabled)
		aw_plugin_log("netstack: v2 stage %u at CONNECTED: link gate %s (ping %u/4 gw-known %u)%s",
			(unsigned)g_ns_stage,
			ping_replies && gw_mac_known ? "READY" : "BLOCKED",
			(unsigned)ping_replies, (unsigned)gw_mac_known,
			g_ns_stage == 3 && !(ping_replies && gw_mac_known) ?
				" - stage C will not activate until ping ok" : "");
	{
		char outcome[48];
		aw_snprintf(outcome, sizeof outcome, "connected-ping-%u",
			    (unsigned)ping_replies);
		plug_record(outcome);
	}

	/* Connected pump: RX, keepalive, heartbeat, DHCP renew. */
	uint32_t last_keepalive = g_ms, last_heartbeat = g_ms;
	uint32_t keepalive_misses = 0;
	while (session_alive(gen)) {
		if (!pump(gen, 100))
			break;
		if (g_ms - last_heartbeat >= 10000) {
			last_heartbeat = g_ms;
			char mbuf[384], nsbuf[192];
			ns_counters_str(nsbuf, sizeof nsbuf);
			aw_snprintf(mbuf, sizeof mbuf,
				    "%s alive CONNECTED ip %s gw %s rx_frames %u rx_bytes %u ns_rx %u ns_tx %u tick_ms %u %s\n",
				    AT_VERSION, ip_s, gw_s,
				    (unsigned)rx_frames, (unsigned)rx_bytes,
				    (unsigned)ns_rx_seen,
				    (unsigned)ns_tx_seen, (unsigned)g_ms,
				    nsbuf);
			aw_write_file("anytether_plugin_alive.txt", mbuf,
				      strlen(mbuf));
			/* Gate recovery: initial ping missed but link
			 * may work; retry gateway ping every heartbeat
			 * while stage B/C gate is blocked. */
			/* F4: gateway ping every heartbeat (10 s)
			 * in stage B/C, not only while blocked, so
			 * phone freshness is a live signal and a
			 * tethering-off phone goes stale <=30 s.
			 * Plugin ping replies never verify (id
			 * excluded in rx credit). */
			if (g_netstack_enabled && g_ns_stage >= 2 &&
			    gw_mac_known && dhcp_gateway && conn_ip) {
				static uint16_t hb_ping_seq;
				n = eth_build_icmp_echo(frame, sizeof frame,
					our_mac, gw_mac, conn_ip,
					dhcp_gateway, ping_id,
					(uint16_t)(0x40 + ++hb_ping_seq));
				if (n)
					tx_eth(frame, n);
				if (!g_ns_link_ready)
					aw_plugin_log("netstack: v2 link gate blocked, gateway ping retry sent (replies %u)",
						(unsigned)ping_replies);
			}
		}
		if (g_ms - last_keepalive >= 10000) {
			last_keepalive = g_ms;
			id = next_request_id++;
			n = rndis_build_keepalive(ctrl_buf, sizeof ctrl_buf,
						  id);
			rlen = rndis_command(gen, ctrl_buf, n,
					     RNDIS_MSG_KEEPALIVE, id);
			uint32_t ka_status = 0xFFFFFFFFu;
			if (rlen && rndis_parse_status_complete(
					    ctrl_resp, rlen,
					    RNDIS_MSG_KEEPALIVE, id,
					    &ka_status) &&
			    ka_status == 0) {
				keepalive_misses = 0;
			} else {
				keepalive_misses++;
				aw_plugin_log("rndis: KEEPALIVE miss %u (non-fatal)",
					      (unsigned)keepalive_misses);
			}
		}
		if ((int32_t)(g_ms - dhcp_renew_at_ms) >= 0) {
			/* v6: plugin renews its own NAT lease even while
			 * Stage C active (title DHCP is answered locally
			 * with title identity, never forwarded). */
			aw_plugin_log("dhcp: renewing lease");
			dhcp_state = 3;
			n = eth_build_dhcp(frame, sizeof frame, our_mac,
					   dhcp_xid, 3, conn_ip, dhcp_server);
			tx_eth(frame, n);
			uint32_t w = 0;
			while (dhcp_state == 3 && w < 2000 && pump(gen, 50))
				w += 50;
			if (dhcp_state == 4) {
				dhcp_renew_at_ms = g_ms +
					(dhcp_lease_s ? eth_clamp_lease(dhcp_lease_s) * 500u
						      : 60000u);
				aw_plugin_log("dhcp: renewed, ip %s", ip_s);
			} else if (dhcp_state == 0) {
				/* NAK: full re-DISCOVER, conn_ip kept
				 * until new ACK replaces it */
				aw_plugin_log("dhcp: renew NAK, re-DISCOVER");
				dhcp_xid ^= g_ms ^ 0x5A5Au;
				dhcp_state = 1;
				n = eth_build_dhcp(frame, sizeof frame,
						   our_mac, dhcp_xid, 1, 0, 0);
				tx_eth(frame, n);
				uint32_t w2 = 0;
				while (dhcp_state == 1 && w2 < 2000 &&
				       pump(gen, 50))
					w2 += 50;
				if (dhcp_state == 2) {
					dhcp_state = 3;
					n = eth_build_dhcp(frame, sizeof frame,
							   our_mac, dhcp_xid, 3,
							   conn_ip, dhcp_server);
					tx_eth(frame, n);
					w2 = 0;
					while (dhcp_state == 3 && w2 < 2000 &&
					       pump(gen, 50))
						w2 += 50;
				}
				if (dhcp_state == 4) {
					dhcp_renew_at_ms = g_ms +
						eth_clamp_lease(dhcp_lease_s) * 500u;
					aw_plugin_log("dhcp: re-DISCOVER ACK");
				} else {
					dhcp_state = 4;
					dhcp_renew_at_ms = g_ms + 30000;
					aw_plugin_log("dhcp: re-DISCOVER no ACK, retry 30 s (old lease kept)");
				}
			} else {
				dhcp_state = 4; /* keep using the lease */
				dhcp_renew_at_ms = g_ms + 30000;
				aw_plugin_log("dhcp: renew no ACK, retry in 30 s");
			}
		}
	}

	netstack_on_session_end();
	if (plugin_disabled() && device_present && device_gen == gen) {
		/* Clean teardown: HALT best-effort before unregister. */
		id = next_request_id++;
		n = rndis_build_halt(ctrl_buf, sizeof ctrl_buf, id);
		uint32_t st;
		control_xfer(gen, 0x21, RNDIS_CDC_SEND_ENCAPSULATED_COMMAND,
			     0, layout.control_interface, ctrl_buf, n, 1000,
			     &st, NULL);
		aw_plugin_log("rndis: HALT sent (disable flag), status 0x%08X",
			      (unsigned)st);
	} else {
		aw_plugin_log("session: phone removed/re-enumerated, waiting for next plug");
		breadcrumb_ex("Phone unplugged - plug phone + enable USB tethering", true);
	}
}

static bool resolve(HANDLE kernel, uint32_t ordinal, void **slot, const char *name)
{
	*slot = 0;
	const NTSTATUS status = XexGetProcedureAddress(kernel, ordinal, slot);
	const bool ok = status >= 0 && *slot != 0;
	aw_plugin_log("usb: ordinal %u %s -> %s 0x%08X", (unsigned)ordinal, name, ok ? "ok" : "MISSING",
		(unsigned)(uint32_t)(uintptr_t)*slot);
	return ok;
}


static bool resolve_all(void)
{
	HANDLE kernel = 0;
	if (XexGetModuleHandle("xboxkrnl.exe", &kernel) != 0) {
		aw_plugin_log("plugin: xboxkrnl.exe handle not found");
		return false;
	}
	bool ok = true;
	ok &= resolve(kernel, ORD_ADD_DEVICE_COMPLETE, &fn_add_complete, "UsbdAddDeviceComplete");
	ok &= resolve(kernel, ORD_CANCEL_ASYNC_TRANSFER, &fn_cancel, "UsbdCancelAsyncTransfer");
	ok &= resolve(kernel, ORD_GET_DEVICE_SPEED, &fn_get_speed, "UsbdGetDeviceSpeed");
	resolve(kernel, ORD_RESET_DEVICE, &fn_reset_device, "UsbdResetDevice v59");
	ok &= resolve(kernel, ORD_OPEN_DEFAULT_ENDPOINT, &fn_open_default, "UsbdOpenDefaultEndpoint");
	ok &= resolve(kernel, ORD_QUEUE_ASYNC_TRANSFER, &fn_queue, "UsbdQueueAsyncTransfer");
	ok &= resolve(kernel, ORD_QUEUE_CLOSE_DEFAULT_ENDPOINT, &fn_close_default, "UsbdQueueCloseDefaultEndpoint");
	ok &= resolve(kernel, ORD_REMOVE_DEVICE_COMPLETE, &fn_remove_complete, "UsbdRemoveDeviceComplete");
	ok &= resolve(kernel, ORD_REGISTER_DRIVER_OBJECT, &fn_register, "UsbdRegisterDriverObject");
	ok &= resolve(kernel, ORD_UNREGISTER_DRIVER_OBJECT, &fn_unregister, "UsbdUnregisterDriverObject");
	ok &= resolve(kernel, ORD_GET_DEVICE_DESCRIPTOR, &fn_get_descriptor, "UsbdGetDeviceDescriptor");
	ok &= resolve(kernel, ORD_GET_ENDPOINT_DESCRIPTOR, &fn_get_endpoint, "UsbdGetEndpointDescriptor");
	ok &= resolve(kernel, ORD_OPEN_ENDPOINT, &fn_open_endpoint, "UsbdOpenEndpoint");
	ok &= resolve(kernel, ORD_QUEUE_CLOSE_ENDPOINT, &fn_close_endpoint, "UsbdQueueCloseEndpoint");
	aw_usbd_dpc_init(kernel);
	rescan_init(kernel);
	return ok;
}

static void plugin_thread_raise(void)
{
	/* Exactly xbox360-bluetooth: HW thread 4, priority +2 (Guide/
	 * Aurora starve HW2; the plugin thread must not fight Aurora).
	 * Usbd calls still go through the DPC ring, never direct. */
	uint32_t region; uint32_t previous = 0;
	__asm__ volatile("mr %0, 13" : "=r"(region));
	void *self = (void *)(uintptr_t)*(volatile uint32_t *)(uintptr_t)(region + 0x100u);
	NTSTATUS moved = KeSetAffinityThread(self, 1u << 4, &previous);
	int32_t old = KeSetBasePriorityThread(self, 2);
	aw_plugin_log("thread: affinity 0x%02X -> 0x10 status 0x%08X priority %d -> 2",
		(unsigned)previous, (unsigned)moved, (int)old);
}
/* Boot-plugged phone: it was enumerated before we registered and
 * parked in the kernel unrecognized-port table (0x801A7FA0, 20 x
 * {node, mask}); ordinal 890 re-offers those ports to class
 * drivers. It queues transfers/timers on unlocked Usbd state, so
 * it runs on Usbd's DPC (ring), and only after the running title
 * has switched and settled 8 s - a title switch resets
 * unrecognized ports itself and the two must not overlap (xcn
 * INTERNALS.md). Bounded refires cover a replug declined while
 * a removal close-chain was still running. */
static uint8_t rescan_ctx[0x1000] __attribute__((aligned(16)));
static HANDLE *rescan_title_handle;
static HANDLE rescan_title_seen;
static uint32_t rescan_stable_ms, rescan_wait_ms, rescan_fires;
static uint32_t rescan_last_fire_ms, rescan_last_removes;
static bool rescan_title_switched;
static bool rescan_in_flight;
static uint32_t rescan_in_flight_since_ms;
static void rescan_init(HANDLE kernel)
{
	void *p = 0;
	XexGetProcedureAddress(kernel, ORD_RESCAN_UNRECOGNIZED, &p);
	if ((uint32_t)(uintptr_t)p == 0x800D9BB8u &&
	    ((uint32_t *)p)[0] == 0x7D8802A6u &&
	    ((uint32_t *)p)[1] == 0x4803300Du)
		fn_rescan_unrecognized = p;
	p = 0;
	XexGetProcedureAddress(kernel, 403, &p); /* XexExecutableModuleHandle */
	if (p && MmIsAddressValid(p))
		rescan_title_handle = (HANDLE *)p;
	rescan_title_seen = rescan_title_handle ? *rescan_title_handle : 0;
	aw_plugin_log("rescan: ordinal 890 %s, title handle %s",
		fn_rescan_unrecognized ? "verified" : "unavailable (replug boot phone)",
		rescan_title_handle ? "ok" : "missing");
}
static void rescan_poll(void)
{
	if (!fn_rescan_unrecognized || device_present || removing)
		return;
	if (rescan_fires >= 40)
		return;
	HANDLE now = rescan_title_handle ? *rescan_title_handle : 0;
	if (now != rescan_title_seen) {
		rescan_title_seen = now;
		rescan_title_switched = true;
		rescan_stable_ms = 0;
	} else {
		rescan_stable_ms += 250;
	}
	rescan_wait_ms += 250;
	bool settled = rescan_stable_ms >= 8000; /* v1: Aurora may already be title at register, switch may never come */
	if (rescan_in_flight) {
		if (g_ms - rescan_in_flight_since_ms < 15000)
			return; /* v1 single-flight 15 s: ctx may still be live */
		rescan_in_flight = false;
	}
	if (!settled)
		return;
	if (rescan_fires && g_ms - rescan_last_fire_ms < 15000)
		return; /* v1: bounded re-offer every 15 s while absent */
	uint32_t parked = 0;
	for (int i = 0; i < 20; i++)
		if (*(volatile uint32_t *)(uintptr_t)(0x801A7FA0u + i * 8))
			parked++;
	aw_plugin_log("rescan: v1 diag parked %u node0 %08X mask0 %08X select %u seen %04X:%04X add %u remove %u fires %u wait %u stable %u switched %u", (unsigned)parked, (unsigned)*(volatile uint32_t *)(uintptr_t)0x801A7FA0u, (unsigned)*(volatile uint32_t *)(uintptr_t)0x801A7FA4u, (unsigned)select_count, (unsigned)seen_vid, (unsigned)seen_pid, (unsigned)add_count, (unsigned)remove_count, (unsigned)rescan_fires, (unsigned)rescan_wait_ms, (unsigned)rescan_stable_ms, (unsigned)rescan_title_switched);
	/* v1: fire even if parked reads 0 - table may not list a hung/claimed port, ordinal 890 re-queries */
	memset(rescan_ctx, 0, sizeof rescan_ctx);
	/* KEVENT at ctx+0x1C, hand-initialised (notification event,
	 * unsignalled, wait list self-linked; xcn layout). */
	uint8_t *ev = rescan_ctx + 0x1C;
	ev[2] = 4; /* dispatcher header size, in words */
	*(uint32_t *)(ev + 8) = (uint32_t)(uintptr_t)(ev + 8);
	*(uint32_t *)(ev + 12) = (uint32_t)(uintptr_t)(ev + 8);
	AW_BARRIER();
	aw_plugin_log("rescan: %u unrecognized port(s), re-offering (fire %u)",
		(unsigned)parked, (unsigned)(rescan_fires + 1));
	rescan_in_flight = true;
	rescan_in_flight_since_ms = g_ms ? g_ms : 1;
	aw_usbd_rescan(rescan_ctx); /* sync submission, DPC executes */
	rescan_fires++;
	rescan_last_fire_ms = g_ms;
	rescan_last_removes = remove_count;
}

void plugin_main(HANDLE module)
{
	(void)module;
	plugin_thread_raise();
	/* Alive marker first, to every plausible path, retrying while
	 * drives mount (AnyWiFi pattern). No marker anywhere = plugin
	 * never loaded (launch.ini/path/PeerSlop), which is the answer. */
	static const char *log_paths[] = {
		"\\Device\\Harddisk0\\Partition1\\Apps\\AnyTether360\\AnyTether360.log",
		"\\Device\\Harddisk0\\Partition1\\AnyTether360.log",
		"\\Device\\Mass0\\Apps\\AnyTether360\\AnyTether360.log",
		"\\Device\\Mass0\\AnyTether360.log",
		"\\Device\\Mass1\\Apps\\AnyTether360\\AnyTether360.log",
		"\\Device\\Mass1\\AnyTether360.log",
	};
	uint32_t marker_mask = 0;
	for (uint32_t attempt = 0; attempt < 6 && !marker_mask; attempt++) {
		char mbuf[96];
		aw_snprintf(mbuf, sizeof mbuf,
			    "%s alive, attempt %u, kernel build %u\n",
			    AT_VERSION, (unsigned)attempt,
			    (unsigned)XboxKrnlVersion->build);
		marker_mask = aw_write_all("anytether_plugin_alive.txt", mbuf,
					   strlen(mbuf));
		if (!marker_mask) {
			int64_t delay = -50000000LL;
			KeDelayExecutionThread(0, 0, &delay);
		}
	}
	aw_set_home_dir(marker_mask);
	for (uint32_t i = 0; i < 6; i++)
		if (marker_mask & (1u << i)) {
			aw_plugin_log_open(log_paths[i]);
			break;
		}
	aw_plugin_log("plugin: %s starting, marker mask 0x%02X", AT_VERSION,
		      (unsigned)marker_mask);
	aw_plugin_log("plugin: kernel build %u (need 17559)",
		      (unsigned)XboxKrnlVersion->build);
	if (XboxKrnlVersion->build != 17559) {
		aw_plugin_log("plugin: refusing on different kernel, unloading");
		return;
	}
	if (plugin_disabled()) {
		aw_plugin_log("plugin: anytether_disable.txt present, unloading");
		return;
	}
	g_ns_stage = netstack_read_stage();
	if (aw_file_exists("anytether_enable_netstack.txt") && !g_ns_stage)
		aw_plugin_log("netstack: v2 anytether_enable_netstack.txt alone no longer enables forwarding; write A/B/C to anytether_netstack_stage.txt (default off)");
	netstack_boot_guard(); /* Gate1 strikes, before enable decision */
	g_netstack_enabled = g_ns_stage >= 1 && g_ns_stage <= 3 &&
		!g_ns_boot_disabled;
	if (g_ns_stage && g_ns_boot_disabled)
		aw_plugin_log("netstack: v2 boot guard disables netstack this boot (%s), phone link unaffected",
			g_ns_safe_mode ? "safe mode, 2+ strikes" :
					"leftover-marker strike");
	aw_plugin_log("netstack: v2 stage %u enabled %u (default off; A pass-through, B mirror, C forwarding+120s revert)",
		(unsigned)g_ns_stage, (unsigned)g_netstack_enabled);
	bool guard_ok = guard_boot();
	breadcrumb_ex(guard_ok ? "started - plug phone, enable USB tethering"
			       : "SAFE MODE (boot guard)", true);
	if (!guard_ok) {
		uint32_t hb = 0;
		while (!plugin_disabled()) {
			int64_t d = -10000000LL;
			KeDelayExecutionThread(0, 0, &d);
			g_ms += 1000;
			if (++hb % 10 == 0) {
				char mbuf[320], nsbuf[192];
				ns_counters_str(nsbuf, sizeof nsbuf);
				aw_snprintf(mbuf, sizeof mbuf,
					    "%s alive SAFE heartbeat=%u (delete anytether_guard.txt + reboot to retry) %s\n",
					    AT_VERSION, (unsigned)hb, nsbuf);
				aw_write_file("anytether_plugin_alive.txt",
					      mbuf, strlen(mbuf));
			}
		}
		aw_plugin_log("plugin: SAFE disable flag, unloading");
		return;
	}
	if (g_netstack_enabled)
		netstack_stagea_install(); /* schedule only: 60 s settle, one-by-one */
	if (!resolve_all()) {
		aw_plugin_log("plugin: missing ordinals, unloading");
		if (g_netstack_enabled)
			netstack_park_if_installed();
		return;
	}
	{ int64_t d = -80000000LL; KeDelayExecutionThread(0, 0, &d); g_ms += 8000; }
	memset(&driver_object, 0, sizeof driver_object);
	driver_object.add_device = (void *)add_device;
	driver_object.remove_device = (void *)remove_device;
	driver_object.select_device = (void *)select_device;
	aw_usbd_register(&driver_object);
	aw_plugin_log("plugin: driver registered; plug phone into a front USB port and enable USB tethering");
	breadcrumb("plugin loaded, waiting for phone");

	uint32_t handled_gen = 0;
	uint32_t last_removes = 0;
	uint32_t heartbeat_s = 0;
	while (!plugin_disabled()) {
		if (g_netstack_enabled)
			netstack_poll();
		rescan_poll();
		if (remove_count != last_removes) {
			last_removes = remove_count;
			aw_plugin_log("plugin: phone removed count %u gen %u close %u/%u, waiting",
				      (unsigned)remove_count,
				      (unsigned)device_gen,
				      (unsigned)aw_close_step,
				      (unsigned)aw_close_count);
		}
		if (device_present && device_handle &&
		    device_gen != handled_gen) {
			handled_gen = device_gen;
			/* Session blocks until remove/disable (parked
			 * failures included): one phone, one session. */
			run_session(device_gen);
			continue;
		}
		sleep_ms(250);
		if (++heartbeat_s % 40 == 0) {
			char mbuf[384], nsbuf[192];
			ns_counters_str(nsbuf, sizeof nsbuf);
			aw_snprintf(mbuf, sizeof mbuf,
				    "%s alive heartbeat=%u present=%u select=%u seen=%04X:%04X %s\n",
				    AT_VERSION, (unsigned)heartbeat_s,
				    (unsigned)device_present,
				    (unsigned)select_count,
				    (unsigned)seen_vid, (unsigned)seen_pid,
				    nsbuf);
			aw_write_file("anytether_plugin_alive.txt", mbuf,
				      strlen(mbuf));
		}
	}
	aw_plugin_log("plugin: disable flag seen, unregistering");
	if (g_netstack_enabled)
		netstack_park_if_installed(); /* resident if detours live */
	aw_usbd_unregister(&driver_object);
	sleep_ms(1000);
	aw_plugin_log("plugin: unloaded");
}
