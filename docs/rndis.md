# RNDIS notes (AnyTether360 v1)

Clean-room implementation from protocol facts and the observable
behaviour of Linux `rndis_host`. No code was copied from
NetUsb360/CUsbEnet (GPL-2.0; protocol facts only, credited here as
prior art for USB-Ethernet on Xbox 360) or from Linux.

## Device shape (Samsung Android USB tethering)

- Samsung VID `04E8`; PIDs `6863`/`6864` seen on Samsung tethering
  (Galaxy A15 exact PID unverified — match by interface class, log
  VID/PID/descriptors).
- Control interface class `E0/01/03` (newer) or `02/02/FF` (older
  Android); `EF/04/01` also accepted. Interrupt IN endpoint.
- Data interface class `0A/00/00` (CDC Data), bulk IN + bulk OUT.
- Composite device: RNDIS sits beside MTP/ADB/etc. interfaces.
  Toggling USB tethering re-enumerates the phone (new PID).

## Control channel

CDC encapsulated commands to the control interface:
`SEND_ENCAPSULATED_COMMAND` (0x00, bmRequestType 0x21) and
`GET_ENCAPSULATED_RESPONSE` (0x01, 0xA1), wIndex = control
interface number. The interrupt endpoint signals
RESPONSE_AVAILABLE; v1 logs notifications but polls GET, which is
robust if the interrupt path misbehaves. Android gadgets may stall
GET until a response exists; EP0 stalls clear on the next setup.

Sequence (Linux `rndis_host` order):

1. `REMOTE_NDIS_INITIALIZE_MSG` (type 2, version 1.0, host
   MaxTransferSize 0x4000) -> completion (medium 0 = 802.3).
2. `QUERY` OID_802_3_PERMANENT_ADDRESS (**0x01010101**; note
   0x01010102 is OID_802_3_CURRENT_ADDRESS — v1 queries permanent
   first, falls back to current) -> 6-byte MAC.
3. `SET` OID_GEN_CURRENT_PACKET_FILTER (0x0001010E) =
   DIRECTED|BROADCAST|ALL_MULTICAST|PROMISCUOUS = **0x2D**
   (bits 0x01/0x08/0x04/0x20). Data flows after this.
4. Periodic `KEEPALIVE` (type 8); answer device keepalives.
   `HALT` (type 3) on clean teardown. `INDICATE_STATUS` (type 7)
   handled inline (media connect 0x4001000B / disconnect 0x4001000C).

All fields little-endian. InformationBufferOffset / DataOffset are
relative to byte 8 of the message: query/set offset 20 (28-byte
header), packet DataOffset 36 (44-byte header). Host tests pin these
with known-answer byte vectors.

## Data channel

`REMOTE_NDIS_PACKET_MSG` (type 1): 44-byte header + one Ethernet
frame. A bulk-IN transfer may carry several packet messages; the
parser iterates with bounds checks. Bulk OUT pads one zero byte
when the total would be an exact multiple of the endpoint
maxpacket, so the host never sends a zero-length packet.

## Network

The phone is DHCP server + NAT gateway (typically 192.168.42.x).
The plugin runs its own DHCP client, ARPs the gateway, pings it,
answers ARP who-has for its lease, renews at half-lease.

## What will / won't appear on the console

- Won't: dashboard wireless entry, phone storage/MTP on the Xbox.
- Will: stage/log/heartbeat files in `Hdd1:\Apps\AnyTether360\`,
  CONNECTED stage with IP/gateway/MAC/ping count.
- NAT caveat: outbound works through the phone; inbound from the
  home LAN (FTP to the console) may not, because the console sits
  behind the phone's NAT. Plan remote access accordingly (the
  console-initiated direction is fine).

## Sources

- Linux `drivers/net/usb/rndis_host.c` + `include/linux/usb/rndis_host.h`
  behaviour (message layouts, offsets, default filter, OID values),
  read as protocol facts.
- RNDIS protocol facts as verified in Omar's 2026-12-22 research
  brief (classes, Samsung VID/PIDs, encapsulated commands).
- AnyWiFi360 (Omar's own GPL-3.0 project) for Xbox 360 Usbd/plugin
  infrastructure and DHCP/ARP/ICMP logic.
