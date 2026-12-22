# AnyTether360

**Use your phone's USB tethering as the network connection on a homebrew Xbox 360.**

Plug a Samsung/Android phone into a front USB port of the console with a
regular USB cable, turn on **USB tethering** on the phone, and the Xbox
gets a network connection through the phone — the same "USB Ethernet"
the phone already gives a PC, now spoken by a DashLaunch plugin.

> **Status: work in progress, not yet tested on hardware.**
> The v1 plugin is built and host-tested, but it has not run on a real
> console yet. **No code is published here until the first console test
> passes** — this page explains the project while that test is pending.
> Nothing in this repository is a download yet.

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
   to prove the link.
4. Forward Ethernet frames between the phone and the console's network
   stack, so Aurora, FTP and games see a normal network connection
   (this forwarding step is phase 2 — see the roadmap).

The phone does the hard parts: Wi-Fi or mobile data, NAT, and the DHCP
server. There is no Wi-Fi firmware to upload, no WPA handshake, no
network scan, and no password stored anywhere — which makes this much
simpler than driving a generic USB Wi-Fi adapter directly.

## What it will / won't look like

- No entry in the dashboard wireless settings — that screen only knows
  Microsoft's official adapter. This is a plugin with a stage/log file,
  and then Aurora simply has network.
- It will **not** run at the same time as
  [AnyWiFi360](https://github.com/omar512876/AnyWiFi360) (the sister
  project that drives a generic MT7601U USB Wi-Fi adapter). One network
  plugin at a time.
- NAT caveat: the phone NATs the console, so outbound internet should
  work well; inbound connections from the home LAN (for example FTP
  *to* the console from a PC) may not reach it through the phone.

## Target setup

- Xbox 360, dashboard/kernel **17559**, PeerSlop softmod (DashLaunch
  plugins), Aurora dashboard.
- Samsung Galaxy A15 (first test device); other Android phones that
  tether over RNDIS should follow. Phones that tether over CDC-NCM
  instead (for example newer Pixels) would need a second driver.
- A regular USB cable. No adapter, nothing to buy.

## Roadmap

- [x] RNDIS core (message builders/parsers, descriptor matching) with
      host tests
- [x] Plugin shell: USB claim, RNDIS handshake, DHCP/ARP/ping proof,
      stage file + heartbeat + log
- [ ] **First console test**: `CONNECTED ip 192.168.42.x ping 4/4`
- [ ] Publish the code here once that test passes
- [ ] Netstack forwarding so Aurora/games use the phone connection
- [ ] Guide-button status UI, more phones, speed work

## Credits and licence

Clean-room RNDIS implementation from protocol facts and the behaviour
of Linux's `rndis_host` driver. The network-stack approach is informed
by studying NetUsb360 / CUsbEnet (facts only, no code copied).
USB infrastructure adapted from
[AnyWiFi360](https://github.com/omar512876/AnyWiFi360).

GPL-3.0-or-later, like AnyWiFi360. Developed with AI assistance,
reviewed and hardware-tested by the author.
