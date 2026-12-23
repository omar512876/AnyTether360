# AnyTether360 v8 interface (host-only, console-unverified)

Approved design (Omar 2026-12-23): modern Xbox 360 Metro,
white + Xbox green `#76BC21`, light grey rows, lowercase
titles, flat tiles — green phone tile, download tile,
upload·ping tile, menu Reconnect / Connection details /
Turn AnyTether off, footer A Select B Back Y Details,
gamertag + clock. States ONLINE / CONNECTING / NO PHONE /
TETHERING OFF / ERROR with wizard help. Guide → Media row is
the end goal; research verdict is that there is no Guide
extension API and AnyLink360-style integration means
repurposing a stock Media row via xam IAT hooks (714/745,
xam@421 WMC fallback) plus an own-drawn overlay panel. This
build ships route (c) Manager + status IPC now, with the
Guide spike staged behind flags.

## Version: v8.0-ui (not v7.4)

The interface is a new user-facing surface (Manager title,
status/command IPC, toasts, probe), which is a major-version
feature, while forwarding is the proven v7.3 code plus three
inert-by-default touches (TX byte counter, ping send tick,
user forwarding-off latch). Calling it v7.4 would imply a
forwarding change that needs re-proving; v8.0-ui says
"interface release, forwarding unchanged" — and that claim
is test-backed: `make test` (434 core + 307 status + 153 UI model +
342 guide + 113 adversarial) and `make sim` (13,081) all
green, `check_plugin` clean (56,621 instructions, no
FP/VMX) for the guide build. Adversarial audit:
goals hidden_files/v8-ui-audit.md. The `-ui` suffix keeps console logs
honest that this binary is not yet hardware-proven; drop it
after the console test script below passes.

## Flag behaviour (all default OFF, delete + reboot = v7.3)

| File in the plugin home folder (beside the log) | Effect |
| --- | --- |
| `anytether_ui.txt` | Plugin publishes `anytether_status.txt` at 1 Hz (atomic write, immediate on state change/ack) and polls `anytether_cmd.txt` at 1 Hz, home folder only. The flag is checked every 5 s for the first 120 s of boot, then latched: absent = no publish, no command poll, zero UI file I/O after boot (v7.3 behaviour). The test package includes this file so the interface works on install; deleting it + reboot is the recovery path. |
| `anytether_toast.txt` | Toast transition detection + throttle run and log, but the `XNotifyQueueUI` (xam ordinal 656) call is **compile-guarded off** (`AT_UI_TOAST_CALL 0` in the plugin): the plain-toast type value is unverified from a primary source and a toast was an AnyWiFi360 v25 plug-freeze suspect. This file alone cannot fire a toast in this build. Promotion path: prove the call in a throwaway title, pin the type, rebuild with the guard on, then this flag enables ONLINE/disconnect toasts (plugin thread only, ≥10 s apart). |
| `anytether_guide_probe.txt` | Read-only Guide probe, once, checked at 60 s uptime (create + reboot): resolves xam ordinals 714/745/421/420/656 and the `hud.xex` module handle, logs addresses. No hooking, no patching, no hud memory dereference. Suppressed when `anytether_guide.txt` is present (new flag wins, any content). |
| `anytether_guide.txt` | Guide row spike, content `probe`/`row`/`panel` (or 1/2/3), parsed once at boot and latched (mid-boot edits never arm; delete/change while enabled = instant disable, reboot to apply). Absent/invalid/off = off, zero guide file I/O. `probe` = read-only resolve + hud thunk scan. `row` = intercept 714/745/421 stock thunks, log caller/args/Guide-open, always chain. `panel` = row plus suppress xam@421 ONLY on a pinned Guide-open caller/args signature; the signature is currently UNPINNED, so panel mode logs + chains like row and never suppresses (staged test: row logs pin the signature first). Foreign (already-hooked) thunks are never chained without import-directory proof, which does not exist yet, so they refuse. Boot guard `anytether_guide_guard.txt` (strikes/blacklist/risky/exercised, fail-closed parse, multi-dir OR-merge): the risky marker clears only after the hook was exercised (row: first hit; panel: open+close, or chained hit while suppress is unpinned) plus stable time, never on time alone. Safe mode never installs. Hooks capture/forward 12 args (714 takes 9; an 8-arg hook would corrupt its overlapped pointer). A no-image probe retries every 30 s, max 10 attempts, re-checking the title-stable gate each time; a completed scan is definitive. Overlay drawing is still `overlay_draw_ok=0` (VdSwap prologue unpinned), input capture is mask-only (`input_hook=none-mask-only`), and the row label is not patched. |

The Manager title itself is a separate `.xex`; launching or
crashing it cannot affect forwarding. Without
`anytether_ui.txt` it honestly shows NO STATUS with the
fix in the wizard line.

## Commands (Manager → plugin, deduped by boot_id + seq)

- **Reconnect**: connected → forces DHCP renew + gateway
  ping in place (USB/RNDIS not torn down; re-open unproven).
  Parked pre-endpoint (`config-fail`/`no-rndis`) → re-runs
  the session in place. Parked later, mid-connect, or no
  phone → REJECTED, panel prompts a replug.
- **Turn AnyTether off** (`forwarding_off`): user latch +
  link-down notify only (hooks pass through, interface claim
  kept — the session-end precedent). Deliberately *not* the
  auto-revert teardown, which latches forwarding off for the
  whole boot. Phone session stays alive.
- **Turn AnyTether on** (`forwarding_on`): clears the latch;
  the existing poll paths re-link/activate. Verified-forwarding
  credit from before turn-off is restored on re-link, so an
  idle title cannot trip the 120 s auto-revert after a toggle.
  REJECTED when stage is not C, the boot guard/safe mode
  disabled netstack, activation failed, or stage C already
  auto-reverted this boot (reboot to retry).

All applied from the plugin thread at safe points
(`pump`/park/main/safe-mode loops), never DPC/hooks.

## Known gaps (honest)

- Ping RTT granularity is the plugin tick (2 ms sleep steps);
  small RTTs read 0–few ms. Internet ping is `-1` (no probe).
- Phone name is the VID default ("Samsung phone"/"USB
  phone"); the USB product string is not fetched yet, so
  "Galaxy A15" will not literally appear.
- Live status *in* the Guide Media row has no precedent;
  realistic Guide v8 is repurposed row → overlay panel with
  live status (this panel, reused via `ui_model.c`).
- Manager exit returns to Aurora/dashboard; a running game
  is exited (route (c) cost, same as AnyLink's Manager).
- Font is xsdk's monospace bitmap, not Segoe; Metro look is
  approximate. Tiles are full-block glyph rows through the
  proven text path.

## Guide spike staged plan (route (a), each step flag-gated)

Implemented in this build, each stage isolated by
`anytether_guide.txt` content (default OFF = v8.0-ui):

1. `probe`: read-only resolve (714/745/421/420/656) + hud
   thunk/slot scan + VdSwap prologue words, one boot logs
   PeerSlop foreign thunks (unattributable, never chained
   without import-directory proof), stock sites per
   ordinal, overflow, slot counts. Decision gate: if
   PeerSlop already hooks these and chaining looks unsafe,
   stop; Manager + configapp is the shipped UX.
2. `row`: intercept stock thunks only, log caller + 12
   args + Guide-open + suppress reason, always chain.
   Answers which ordinal the Media row click reaches.
3. `panel`: row plus suppress xam@421 ONLY on a pinned
   Guide-open caller/args signature. Signature is currently
   UNPINNED, so panel logs + chains like row and never
   suppresses; row logs pin it first. Panel model/draw list
   (white blade, #76BC21 phone tile/selection, download,
   upload·ping, Reconnect/Details/Turn off, A/B/Y/X footer)
   and panel-only input mask/edges are host-tested; overlay
   rasterisation (`overlay_draw_ok=0`, VdSwap prologue
   unpinned), a real input-swallow hook, Manager launch
   from plugin, and row-label patching remain console
   unknowns, in that order. Confirm ordinal 745/421
   identity by RE before trusting either signature.

## Console test script (draft, Omar present, one variable at a time)

Preconditions: v7.3-proven setup (stage file `C`, UsbdSecPatch
on, Ethernet/phone out at boot for Flow B). Keep the v7.3
package handy for rollback. Do not deploy while the console
is in use online via phone without Omar's go-ahead.

1. Install `AnyTether360.xex` (v8.0-ui) + `AnyTether360Manager.xex`
   + `anytether_ui.txt` in `Hdd1:\Apps\AnyTether360\`. Reboot
   (Ethernet + phone out). Expect Aurora offline, stage file
   shows `v8.0-ui`, `anytether_status.txt` appears within ~10 s
   with `state=no_phone` and seq advancing ~1 Hz (FTP check
   while Ethernet in, or Manager step 2).
2. Launch Manager from Aurora. Expect white/green panel,
   NO PHONE, wizard "no phone - plug the usb cable…",
   gamertag + clock top right, heartbeat counter moving,
   Reconnect row action does nothing (disabled), Y opens
   details, B returns, B exits to Aurora.
3. Plug phone, enable USB tethering (Flow B). Manager (relaunch
   or leave open) walks CONNECTING → ONLINE; phone tile shows
   Samsung phone, Xbox phone-subnet IP, gateway; download/
   upload rates move under Aurora traffic; ping shows ms.
   Aurora online features work as in v7.3 (forwarding intact).
4. Menu: Reconnect → notice "reconnect accepted", status
   stays ONLINE, lease renews in log. Details (Y): IPs/DNS/
   lease/NAT/counters/last error sane; X shows plugin log
   tail; B back.
5. Turn AnyTether off → notice accepted, forwarding
   not active in details, Aurora loses phone internet
   (expected), phone session still ONLINE in panel. Turn on
   → forwarding active again, Aurora back online. (If Aurora
   does not recover on turn-on, reboot and report — that is
   the main new-behaviour risk.)
6. Unplug phone → panel NO PHONE within ~3 s of status
   change; replug + tethering → ONLINE again. Toggle
   tethering off with phone plugged → TETHERING OFF wizard
   within ~30 s.
7. Stale honesty: delete `anytether_ui.txt`, reboot, launch
   Manager → NO STATUS wizard. Restore file, reboot →
   status back. (Also proves v7.3 recovery path.)
8. Toast flag: create `anytether_toast.txt`, reboot, plug/
   unplug → **no toast expected** (compile-guarded); log
   shows `ui: toast … compile-guarded off`. Delete flag.
9. Guide probe: create `anytether_guide_probe.txt`, reboot,
   wait 90 s in Aurora, read log: `guide-probe:` lines with
   xam@714/745/421/420/656 addresses + hud handle status.
   Guide button still works normally throughout. Delete flag.
10. Guide row stages (separate boots, Omar present):
    `anytether_guide.txt` = `probe`, reboot, wait 90 s,
    read `guide: probe` lines (ordinals, hud/xam images,
    foreign thunks, VdSwap words). Then `row`, reboot,
    Xbox button → Media → each row, note which click logs
    `guide: intercept hit` with `guide_ui_active=1`.
    `panel` only after the signature is pinned from row
    logs in a rebuild; until then it must log + chain and
    the stock Media action still happens. Delete the flag
    + reboot between stages; any freeze, note guard file
    (`anytether_guide_guard.txt` strikes/blacklist) + last
    log lines and roll back.
11. Regression: full Flow B cold boot exactly as v7.3
    (Ethernet out, phone in after Aurora) → Aurora online.
    Any freeze: note stage file + last log lines, rollback
    to v7.3 package, report.

## v8.2 flicker fix (host-built, console-unverified)

Root cause of the ONLINE/STALE flicker: publish cadence ran on
the sleep-counted `g_ms` clock against the Manager's real-time
3 s stale check, publish sat behind log/USB bursts, rename-over-
existing failed sharing and latched into a truncating overwrite
(torn reads), and the Manager scanned 9 paths every 300 ms and
timestamped after the scan. No counters existed to see any of it.

- Publish/UI cadence on the real clock (`ns_tick_ms`); snapshot
  facts still `g_ms`. Publish before the log snapshot; `ui_poll`
  before netstack/guide in the pump; no flush for the ephemeral
  status file (guard/log writes still flush).
- Hysteresis (`ui_model`): suspect >3 s renders last-good state
  + "status delayed Ns (commands paused)"; STALE only age >8 s
  AND >=3 no-advance polls; advance exits; first sighting never
  ONLINE; command gate strict >3 s.
- Atomic write: rename re-arms periodically (never permanent
  fallback); fallback is non-truncating `FILE_OPEN_IF` +
  write-at-0 + set-EOF. Manager reads device paths with
  share-delete, caches the winning path (full scan on launch /
  winner failure / 5 s), timestamps at the winning read, and
  only logs/breadcrumbs STALE enter/exit. Alias paths
  (`Hdd:\`, `game:\`) keep `fopen`; share mode there is
  unknown, plugin home is a device path.
- Counters: status `diag_publish_count/fail/rename_fail/
  fallback/gap_max/write_max` + 60 s log summary; Manager
  `read_ok/open_fail/parse_fail/torn/no_candidate/seq_advances/
  stale_enters/age/scan_ms` on details. Publish counters in a
  snapshot are as of just before that publish.
- TX accounting only (classification/gating unchanged):
  drained/local_only/nat_drop/reply_title, depth gauge +
  highwater, `queued = drained + depth + flushed` residual in
  log, `orig_called/ret0/retNZ` replace dead completed/
  no-complete, `tx_arp_lan_local`, LAN hook skips counted as
  `tx_skip_lan_hook` (not mirrored), v7.3 diag split into
  three <511 B lines (`tests/check_diag_len.py` in `make test`).
- Ethernet-in verdict: 38 queued frames draining LOCAL_ONLY
  (21 ARP to LAN peer, 17 multicast), `sent=0`, no
  `title_phone_ip` is expected, not a stall; replayed in
  `tests/test_core.c` with a Flow B guard (first who-has-gw
  suppressed, repeat >=500 ms opens ARP proxy).
- Status cap 1024 -> 1536: plugin and Manager must be replaced
  together. Park/installer 10 s sleeps still cannot publish;
  hysteresis shows suspect then stale honestly there.
