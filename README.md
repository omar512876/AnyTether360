# AnyTether360

Use a phone's USB tethering as the network connection on a
homebrew Xbox 360. Plug the phone into a front USB port, turn on
USB tethering, and the console gets internet through the phone.
No adapter to buy, no Wi-Fi password.

Status: v8.2 proven on hardware (2026-12-23, PeerSlop, dashboard
17559, Aurora, Samsung Galaxy A15): Flow B gives Aurora a
phone-subnet lease and online features; Manager ONLINE steady
(no ONLINE/STALE flicker), no revert under the panel 2 min+.
Guide → Media row is staged (probe/row/panel, off by default),
not proven yet. Throughput optimization and repo cleanup pending.
Replace plugin and Manager together (status format grew).

## Use it (Flow B, the proven way)

1. Copy the plugin to `Hdd1:\Apps\AnyTether360\AnyTether360.xex`
   and add it to `launch.ini`:
   `plugin1 = Hdd:\Apps\AnyTether360\AnyTether360.xex`
2. Put `anytether_netstack_stage.txt` beside the `.xex`, containing
   just `C`. No file = forwarding off.
3. Enable UsbdSecPatch. Set the dashboard wired IP/DNS to Automatic.
4. Never load AnyTether360 and AnyWiFi360 at the same time.
5. Shut down. Unplug Ethernet and the phone.
6. Boot to Aurora. Offline at first is normal.
7. Plug the phone in, turn USB tethering on, wait a few minutes.
   Aurora should get a phone-subnet IP (`10.x.x.x`) and come online.

The phone does Wi-Fi/mobile data, NAT and DHCP.

## Notes

- Nothing shows in dashboard wireless settings. Aurora just has
  network.
- Outbound internet works. Inbound from your home LAN (e.g. FTP to
  the console) does not reach it behind the phone NAT. Expected.
- Recovery: unplug the phone, plug Ethernet back in, reboot.
- Disable: create `anytether_disable.txt` beside the `.xex`, reboot.
- Hot Ethernet-pull while running (Flow A) is unproven. Use Flow B.

## How it works

USB tethering phones present as a USB Ethernet adapter speaking
RNDIS. The Xbox 360 has no RNDIS driver. This resident DashLaunch
plugin claims the phone, runs the RNDIS handshake, takes a DHCP
lease from the phone, then forwards frames between the phone and
the console network stack so Aurora/games get their own lease.

Forwarding is off by default. A boot guard turns it off after a
freeze instead of looping. Stage C auto-reverts after 120 s unless
forwarding verifies.

## Manager and Guide

`AnyTether360Manager.xex` is a separate Metro-style panel
(white + Xbox green) showing ONLINE / CONNECTING / NO PHONE and
labelled addresses: Xbox (title) LAN or phone IP, plugin phone
IP, and phone gateway — the title can sit on the home LAN while
the plugin/gateway are on the phone subnet. A brief
"status delayed" note (commands paused) is normal; STALE means
no status advance for over 8 s. It only reads `anytether_status.txt` and writes
`anytether_cmd.txt` (needs `anytether_ui.txt` beside the plugin);
exiting it never breaks the phone link. Guide → Media row panel:
in progress, flag-gated, off by default. There is no Guide
extension API, so it repurposes a stock Media row.

## Build

- `make test` — host tests. `make sim` — simulation harness.
- Plugin `.xex`: xsdk, from `shell/plugin/`.
- Manager `.xex`: xsdk, from `shell/manager/`.

Layout: `plugin/src/` portable core, `shell/plugin/` plugin shell,
`shell/manager/` Manager title, `tests/`, `docs/`, `DESIGN.md`.

## Licence

GPL-3.0-or-later. Clean-room RNDIS from protocol facts and Linux
`rndis_host` behaviour; netstack approach informed by NetUsb360 /
CUsbEnet (facts only, no code copied); USB infrastructure adapted
from [AnyWiFi360](https://github.com/omar512876/AnyWiFi360).
Developed with AI assistance, hardware-tested by the author —
see `AI-DISCLOSURE.md`.
