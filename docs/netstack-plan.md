# Netstack plan — implemented in v2 (console-unverified)

v1 proved RNDIS + DHCP + ping on Omar's console (A15 04E8:6864,
DHCP 10.177.121.108 gw 10.177.121.180, ping 4/4, interrupt-EP
polling fallback). v2 ports the AnyWiFi360 v85 netstack block
(~2,100 lines after adaptation) behind the stage file, default off.

## What was ported vs adapted vs new

Ported (identical modulo renames, verified by normalized diff):
detour engine (16-byte far jump, v53 LR-in-r11 trampoline, spin-trap
publish, r11-write refusal), hook table/installer (60 s settle,
one-per-30 s quiet-first, in-flight blacklist), Gate1 risky
marker/strikes/breadcrumb ring + flush/clean-reset threads, boot
guard, CNicUser walk/parse/register, hook common (pass-through
counters, Stage B mirror frame hunt incl. descriptor deref, Xmit
intercept + XmitComplete, GetLink answer), probe, park-if-installed.

Adapted: file names `anywifi_*` -> `anytether_*`; `ee_mac` ->
`our_mac` (RNDIS-queried, phone-assigned); link gate = DHCP lease +
gateway MAC + ping reply instead of assoc/WPA/DHCP; TX drain ->
`tx_eth` RNDIS bulk wrap; RX -> `rx_dispatch` deliver-first in
parallel with plugin DHCP/ARP/ICMP; Stage B ping/ARP via
`eth_build_*` + `tx_eth`, counters from rx_frames/arp_req_seen
(no TX_STAT_FIFO/BSSID fallback — phone answers ARP); detour state
tag `v2` only (AnyWiFi done mask ignored, remap all 10); breadcrumb
lock ported into `breadcrumb_ex`.

New/stricter than AnyWiFi v85 shell: validated direction-aware
translation from AnyWiFi v73 host core (`plugin/src/translate.c`)
instead of the shell's unvalidated rewrite — malformed/oversize
frames dropped + counted, never forwarded untranslated; verified
forwarding = relevant inbound delivered AND later outbound XNet
frame (AnyWiFi counted inbound alone); no legacy stage-0
activation and `anytether_enable_netstack.txt` alone enables
nothing; activation refuses without a valid title MAC; plugin DHCP
renew + ARP responder park while Stage C active; gateway-ping gate
recovery retry; counters in alive file; pure decisions extracted
to `plugin/src/netstack_core.c` and host-tested (231 checks).

## Stages and safety

Default off. `anytether_netstack_stage.txt` = A/B/C + reboot.
A pass-through remap, B mirror window (ICMP only, cap 512, 10 min),
C activation + 120 s auto-revert to pass-through (link down,
Ethernet replug resumes built-in NIC; XAM UsbEnet bit stays
claimed). Force-revert flag file tests the revert with Ethernet in.
Stage C test only with Omar present; Ethernet pull is his call.

Forwarding is **not proven** until a Stage C console run shows
verified forwarding + real Aurora/game traffic through the phone.
