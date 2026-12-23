# Flag files

All flags live beside `AnyTether360.xex` and are off by default.

Renamed from AnyTether360 to Tether360 (2026-12-23). On-console
names are intentionally unchanged for compatibility with the
deployed v8.2 build and restore snapshot: install folder
`Apps\AnyTether360\`, `AnyTether360.xex`, `AnyTether360.log`,
and every `anytether_*.txt` flag/status/cmd/guard file below.
New Manager builds produce `Tether360Manager.xex`; an existing
`AnyTether360Manager.xex` keeps working.
Deleting a flag and rebooting returns to the previous behaviour.

| File | Effect |
| --- | --- |
| `anytether_netstack_stage.txt` | Forwarding stage: `A` pass-through hooks, `B` mirror window, `C` forwarding. Absent = off. Stage C auto-reverts after 120 s unless forwarding verifies. |
| `anytether_force_revert.txt` | With stage `C`: forces the 120 s auto-revert even if forwarding verifies. Test flag. |
| `anytether_disable.txt` | Plugin does nothing. Recovery path. |
| `anytether_ui.txt` | Publish `anytether_status.txt` (1 Hz) and poll `anytether_cmd.txt` for the Manager. Absent = no UI file I/O after boot. |
| `anytether_toast.txt` | Toast detection/logging only; the toast call is compile-guarded off in this build. |
| `anytether_guide.txt` | Guide spike, content `probe` / `row` / `panel` (or `1`/`2`/`3`), latched at boot: mid-boot edits never arm; deleting/changing it while enabled disables instantly; reboot to apply. `probe` is read-only (resolve + scan, no patching). `row` intercepts stock Guide thunks, logs, always chains. `panel` currently logs + chains like `row`: the suppress signature, overlay drawing and input swallow are unpinned, so it can never strand the user. Foreign (already-hooked) thunks are never chained. Boot-guarded by `anytether_guide_guard.txt`; safe mode never installs. |
| `anytether_guide_probe.txt` | Older read-only Guide probe, once at 60 s uptime. Suppressed when `anytether_guide.txt` exists. |

Safety invariants, all versions: forwarding off by default;
essential hooks only in stage C; boot guard disables netstack
after unclean boots; never load AnyWiFi360 and Tether360
together; UsbdSecPatch on.
