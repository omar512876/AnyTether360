# RNDIS notes

Clean-room, from protocol facts and Linux `rndis_host` behaviour.
No code copied from NetUsb360/CUsbEnet or Linux.

- Phone: Samsung VID `04E8`, PIDs `6863`/`6864` seen; match by
  interface class, not PID (toggling tethering re-enumerates).
- Control interface `E0/01/03` (or `02/02/FF`, `EF/04/01`),
  interrupt IN. Data interface `0A/00/00`, bulk IN + OUT.
- Control: CDC `SEND_ENCAPSULATED_COMMAND` (0x00, 0x21) /
  `GET_ENCAPSULATED_RESPONSE` (0x01, 0xA1), wIndex = control
  interface. Poll GET; the interrupt endpoint is a bonus
  (its open fails `0xC0051010` on the Galaxy A15, polling works).
- Sequence: INITIALIZE (type 2, MaxTransferSize 0x4000) →
  QUERY permanent MAC (OID `0x01010101`, fallback current
  `0x01010102`) → SET packet filter (OID `0x0001010E`) = `0x2D`.
  KEEPALIVE type 8, HALT type 3 on clean teardown,
  INDICATE_STATUS type 7 (media connect `0x4001000B`).
- All fields little-endian (PPC is big-endian: explicit byte
  work). Offsets are relative to byte 8: query/set 20,
  packet DataOffset 36 (44-byte header).
- Data: PACKET_MSG (type 1) = 44-byte header + one Ethernet
  frame. One bulk-IN transfer may carry several. Bulk OUT pads
  one zero byte instead of sending a zero-length packet.
- Phone is DHCP server + NAT gateway. Plugin DHCPs, ARPs the
  gateway, pings it, renews at half-lease.
