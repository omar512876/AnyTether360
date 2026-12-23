# AnyTether360

**Use your phone's USB tethering as the network connection on a homebrew Xbox 360.**

Plug a Samsung/Android phone into a front USB port of the console with a
regular USB cable, turn on **USB tethering** on the phone, and the Xbox
gets a network connection through the phone — the same "USB Ethernet"
the phone already gives a PC, now spoken by a DashLaunch plugin.
No adapter to buy, no Wi-Fi password anywhere.

> **Status: v7.3 — PROVEN on hardware (2026-12-23).**
> On a PeerSlop Xbox 360 (dashboard 17559, Aurora) with a Samsung
> Galaxy A15, Aurora received its own phone-subnet lease
> (`10.109.117.11`, separate from the plugin's own lease) and its
> online features worked through the phone connection.

## How to use it (the proven way — "Flow B")

1. Copy the plugin folder to `Hdd1:\Apps\AnyTether360\` so you have
   `Hdd1:\Apps\AnyTether360\AnyTether360.xex`, and point a DashLaunch
   plugin slot at it in `launch.ini` (plugin1, before xbdm):
   `plugin1 = Hdd:\Apps\AnyTether360\AnyTether360.xex`
2. Put a file named `anytether_netstack_stage.txt` beside the `.xex`
   containing just the letter `C`. (No file = forwarding off, the
   plugin only proves the phone link.)
3. Make sure **UsbdSecPatch is enabled** (USB devices won't be claimed
   without it) and the dashboard's wired IP/DNS settings are on
   **Automatic**.
4. **Never load AnyTether360 and AnyWiFi360 at the same time** — one
   network plugin at a time.
5. Shut the console down. **Unplug Ethernet and the phone.**
6. Boot to Aurora (offline at first is normal).
7. **Plug the phone in and turn USB tethering ON.** Wait a few
   minutes — Aurora should pick up an IP on the phone's subnet
   (something like `10.x.x.x`) and come online.

That's it. The phone does the hard parts: Wi-Fi or mobile data, NAT,
and the DHCP server.

### Good to know

- Nothing appears in the dashboard wireless settings — that screen
  only knows Microsoft's official adapter. Aurora simply has network.
- The phone NATs the console, so outbound internet works, but inbound
  connections from your home LAN (for example FTP *to* the console
  from a PC) won't reach it while it's on the phone subnet. That's
  expected, not a failure.
- Recovery if anything looks stuck: **unplug the phone, plug Ethernet
  back in, reboot.**
- Disable any time by creating `anytether_disable.txt` beside the
  `.xex` and rebooting. Delete `anytether_netstack_stage.txt` to turn
  forwarding off while keeping the phone-link proof.

## The idea

When you enable USB tethering, an Android phone presents itself to the
host as a USB Ethernet adapter speaking **RNDIS** (Remote NDIS, a
Microsoft protocol). Windows ships an RNDIS driver, so a PC gets
internet over a plain USB cable with zero setup. The Xbox 360 has no
RNDIS driver, so plugging the phone into the console does nothing.

AnyTether360 is a resident DashLaunch plugin that teaches the console
to speak RNDIS:

1. Claim the phone's RNDIS interfaces (control class `E0/01/03` or the
   older Android `02/02/FF`, plus its CDC-data bulk endpoints).
2. Run the RNDIS handshake: INITIALIZE → query the MAC address → set
   the packet filter so data starts flowing.
3. Take a DHCP lease from the phone, ARP for the gateway, and ping it
   to prove the link (`CONNECTED ip ... ping 4/4` in the stage file).
4. Forward Ethernet frames between the phone and the console's network
   stack (kernel NIC detours, Stage C), bridging the console's own
   DHCP so Aurora/games get a real phone-subnet lease, with NAT and
   ARP/DHCP translation for the other cases.

Safety is built in: forwarding is off by default, a boot guard strikes
netstack off after a freeze instead of looping, detour installs are
observed one by one with an in-flight blacklist, and Stage C
auto-reverts to pass-through after 120 s unless forwarding actually
verifies (a force-revert file exists for testing that path with
Ethernet still plugged in).

## Target setup

- Xbox 360, dashboard/kernel **17559**, PeerSlop softmod (DashLaunch
  plugins), Aurora dashboard.
- Samsung Galaxy A15 (proven); other Android phones that tether over
  RNDIS should follow. Phones that tether over CDC-NCM instead (for
  example newer Pixels) would need a second driver.
- A regular USB cable. No adapter, nothing to buy.

## Building / testing

- `make test` — portable C99 core tests (423 checks).
- `make sim` — simulation harness (13,081 checks, 1 known-gap XFAIL).
- The plugin `.xex` builds with xsdk from `shell/plugin/`
  (see `shell/plugin/CMakeLists.txt`).

Layout: `plugin/src/` portable core (RNDIS, DHCP/ARP/ICMP, MAC
translation, NAT identity layer, netstack decisions), `shell/plugin/`
Xbox plugin shell, `tests/` host tests + simulation, `docs/` protocol
notes, `DESIGN.md` design record.

## Roadmap

- [x] RNDIS core + plugin shell, host-tested
- [x] First console test: phone claimed, DHCP + ping 4/4 (v1)
- [x] Netstack forwarding: **Aurora online via phone, Flow B (v7.3)**
- [x] Publish the code here
- [ ] Hot Ethernet-pull while running ("Flow A") — still unproven;
      boot with Ethernet out, then plug the phone (Flow B above)
- [ ] Ethernet-replug FTP recovery without a reboot — unproven
- [ ] Guide-button status UI, more phones, speed work

## Credits and licence

Clean-room RNDIS implementation from protocol facts and the behaviour
of Linux's `rndis_host` driver. The network-stack approach is informed
by studying NetUsb360 / CUsbEnet (facts only, no code copied).
USB infrastructure adapted from
[AnyWiFi360](https://github.com/omar512876/AnyWiFi360), the sister
project that drives a generic MT7601U USB Wi-Fi adapter.

GPL-3.0-or-later, like AnyWiFi360. Developed with AI assistance,
reviewed and hardware-tested by the author — see `AI-DISCLOSURE.md`.
