<p align="center"><img src="logo.png" width="160" alt="Tether360 logo"></p>

# Tether360

Formerly AnyTether360. On-console file and folder names keep
the old name for compatibility; see docs/flags.md.

Phone USB tethering (RNDIS) as the network connection on a
homebrew Xbox 360. Plug the phone in, turn on USB tethering,
the console gets internet through the phone.

Status: v8.2. Flow B proven on hardware 2026-12-23 (PeerSlop,
dashboard 17559, Aurora, Samsung Galaxy A15): Aurora online via
phone, Manager ONLINE steady, NO PHONE steady. Hot Ethernet-pull
(Flow A) and Guide → Media row are not proven yet. Throughput
not benchmarked yet; a low B/s reading at idle is idle traffic,
not a speed limit.

## Use (Flow B, the proven way)

1. Copy `AnyTether360.xex` to `Hdd1:\Apps\AnyTether360\` and add
   to `launch.ini`:
   `plugin1 = Hdd:\Apps\AnyTether360\AnyTether360.xex`
2. Put `anytether_netstack_stage.txt` beside it, containing `C`.
   No file = forwarding off.
3. Enable UsbdSecPatch. Dashboard wired IP/DNS: Automatic.
4. Never load Tether360 and AnyWiFi360 at the same time.
5. Shut down. Unplug Ethernet and the phone. Boot to Aurora.
6. Plug the phone in, turn USB tethering on, wait a few minutes.
   Aurora should get a phone-subnet IP (`10.x.x.x`) and come online.

Optional Manager panel: copy `Tether360Manager.xex` (older builds:
`AnyTether360Manager.xex`) beside the
plugin and put `anytether_ui.txt` beside `AnyTether360.xex`.
Replace plugin and Manager together; the status format changes
between versions.

## Notes

- Nothing appears in dashboard wireless settings.
- Outbound internet works. Inbound from your home LAN (FTP to the
  console) does not reach it behind the phone NAT. Expected.
- Recovery: unplug the phone, plug Ethernet back in, reboot.
- Disable: create `anytether_disable.txt` beside the `.xex`, reboot.
- All other flags are off by default: see `docs/flags.md`.

## How it works

Phones present USB tethering as a USB Ethernet adapter speaking
RNDIS; the Xbox 360 has no RNDIS driver. This DashLaunch plugin
claims the phone, runs the RNDIS handshake, takes a DHCP lease,
and forwards frames between phone and console network stack so
Aurora/games get their own lease from the phone.

Forwarding is off by default. A boot guard disables it after a
freeze instead of looping. Stage C auto-reverts after 120 s
unless forwarding verifies.

## Build

- `make test` host tests, `make sim` simulation harness.
- Plugin and Manager `.xex`: xsdk, from `shell/plugin/` and
  `shell/manager/`.
- Layout: `plugin/src/` portable core, `shell/` console shells,
  `tests/`, `docs/`.

## Licence

GPL-3.0-or-later. Clean-room RNDIS from protocol facts and Linux
`rndis_host` behaviour (see `docs/rndis.md`); netstack approach
informed by NetUsb360 / CUsbEnet (facts only, no code copied);
USB infrastructure adapted from
[AnyWiFi360](https://github.com/omar512876/AnyWiFi360).
Developed with AI assistance, hardware-tested by the author —
see `AI-DISCLOSURE.md`.
