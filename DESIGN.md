# AnyTether360 design

Omar's idea (2026-12-22): his PC gets Ethernet from his Samsung
Galaxy A15 over a normal USB cable (USB tethering); the Xbox 360
doesn't. Build the plugin that makes the console do what the PC does.

## Why this is much smaller than AnyWiFi360

AnyWiFi360 drives a raw MT7601U radio: firmware upload, calibration,
scan, WPA2, then DHCP. A tethering phone presents a finished
Ethernet link over RNDIS and runs DHCP+NAT itself. The whole
MT7601/WPA/scan/config-password layer disappears. What remains is
exactly the part AnyWiFi360 already proved on this console: claiming
a USB device from a resident plugin without freezing Aurora.

## Architecture

- **Portable core** (`plugin/src/`): RNDIS + Ethernet helpers, plain
  C99, host-tested with known-answer vectors. All RNDIS fields are
  little-endian; the PPC is big-endian, so encode/decode is explicit
  byte work everywhere.
- **Plugin shell** (`shell/plugin/`): adapted from AnyWiFi360 v85 —
  Usbd DPC call ring (plugin thread never calls Usbd directly),
  synchronous add/remove on Usbd's DPC, endpoint close chain,
  stage/log/heartbeat files, disable flag, boot guard (2 unclean
  sessions -> SAFE mode), boot-plugged rescan (ordinal 890).
- **Session**: claim -> config descriptor -> find RNDIS control+data
  interfaces by class -> open interrupt+bulk endpoints -> RNDIS
  INITIALIZE -> QUERY MAC -> SET packet filter -> DHCP -> ARP
  gateway -> ping x4 -> CONNECTED stage -> keepalive/RX pump/DHCP
  renew. One plug-record log line per plug.
- **Netstack (v2)**: AnyWiFi360 v85 detour block ported after v1
  CONNECTED was proven on console. Default off (no stage file = no
  detours, v1 behaviour intact). Stage A pass-through remap
  (60 s settle, one detour/30 s, in-flight blacklist, Gate1
  marker/strikes/breadcrumbs), Stage B ICMP mirror window, Stage C
  activation after detours + link gate (DHCP lease + gateway MAC +
  ping reply; no WPA/keys on this link) with XAM UsbEnet claim,
  link notify, TX via `tx_eth` RNDIS wrap, RX via `rx_dispatch`,
  own-MAC + SA/DA/ARP/DHCP translation (`plugin/src/translate.c`),
  120 s auto-revert unless forwarding verifies (relevant inbound
  delivered + later outbound XNet frame; outbound-initiated proof
  behind phone NAT). No legacy stage-0 activation, no title-MAC
  adoption (phone assigns our MAC), no BSSID fallback (phone
  answers ARP). Plugin DHCP renew + ARP responder park while
  Stage C active (lease handover to XNet). Host-verified,
  console-unverified; Stage C forwarding not proven.

## Claim policy

The Usbd select callback only sees the device descriptor, so
interface-class matching happens after add from the config
descriptor. The plugin claims: Samsung VID 04E8 (any PID — toggling
tethering re-enumerates with a new PID), device-level RNDIS classes
(E0/01/03, 02/02/FF, EF/04/01), or a candidate interface descriptor
with an RNDIS class. Everything else is refused. A claimed phone
without RNDIS interfaces (tethering off) parks with a stage telling
the user to enable USB tethering; toggling it re-enumerates the
phone and a fresh session starts. Trade-off: a Samsung storage/MTP
device plugged into the Xbox gets claimed and parked — harmless,
documented, and it keeps the A15's exact PID out of the critical
path (still unverified).

## Failure handling (AnyWiFi lessons applied)

- Callbacks record flags only; no logging/file I/O on Usbd's DPC.
- Wedged TRB (cancel never completes) is retired for the session,
  never reused.
- Unplug mid-transfer: remove callback closes all endpoints
  (default last) then completes removal; the session thread exits
  on generation change. No HALT to a gone phone; HALT is sent on
  clean disable-flag teardown.
- Phone re-enumeration on tethering toggle = remove+add, handled as
  a fresh generation/session.
- Control responses are polled (GET_ENCAPSULATED_RESPONSE) with the
  interrupt endpoint as a logged bonus, so a failed interrupt open
  or a silent notification path cannot stall bring-up. Proven on
  console: interrupt open fails 0xC0051010 on the A15, polling
  carries bring-up + keepalive.
- Bulk OUT padding avoids zero-length packets.

## Open risks

- v2 netstack is console-unverified in this binary: Stage A remap
  must re-prove all 10 detours here (AnyWiFi's done mask is
  deliberately not honoured), Stage B mirror was partial in
  AnyWiFi (queued=0), Stage C forwarding is unproven anywhere.
- Nic* signatures/XmitComplete/LinkStateCallback shapes are the
  AnyWiFi-recorded assumptions; frame-plausibility + registered-
  sender checks keep a wrong guess from eating Ethernet traffic.
- UsbdSecPatch must stay enabled, XboxInput disabled (same as
  AnyWiFi360). Never load AnyWiFi360 + AnyTether360 together.
- NAT: inbound LAN->console may not work through the phone;
  outbound-initiated flows are the Stage C success criterion.
