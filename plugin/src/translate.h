// SPDX-License-Identifier: GPL-3.0-or-later
// AnyTether360 MAC identity translation (see translate.c header for
// provenance and scope). Portable C99, host-tested, shared with the
// Xbox plugin shell.
#ifndef ANYTETHER_TRANSLATE_H
#define ANYTETHER_TRANSLATE_H

#include <stdint.h>

#define AT_TRANSLATE_INVALID (-1)

/* Translate one Ethernet frame in place between XNet identity
 * (title MAC) and phone-link identity (own RNDIS MAC).
 * Outbound (XNet -> phone): SA/ARP-sender/DHCP-chaddr+client-id
 * title -> own. Inbound (phone -> XNet): DA/ARP-target/DHCP
 * own -> title. Broadcast/multicast DA never rewritten.
 * Returns MAC fields rewritten (>= 0; UDP checksum fix not counted),
 * or AT_TRANSLATE_INVALID with the frame byte-for-byte untouched
 * (NULL, non-unicast identity, truncated/malformed frame) so the
 * caller drops it instead of forwarding a half-translated frame.
 * title == own is a no-op returning 0. Length never changes. */
int at_translate_outbound(uint8_t *frame, uint32_t len,
			  const uint8_t title_mac[6],
			  const uint8_t own_mac[6]);
int at_translate_inbound(uint8_t *frame, uint32_t len,
			 const uint8_t title_mac[6],
			 const uint8_t own_mac[6]);

#endif
