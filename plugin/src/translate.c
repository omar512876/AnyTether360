// SPDX-License-Identifier: GPL-3.0-or-later
// MAC identity translation, ported from AnyWiFi360 v73 host core
// (plugin/src/core/translate.c, Omar's own GPL project; Option 2 in
// AnyWiFi360 docs/mac-identity.md): the phone assigns our RNDIS MAC
// (own MAC), XNet believes the console title MAC, so forwarding
// rewrites SA title->own outbound and DA own->title inbound, plus
// ARP sender/target HA and DHCP chaddr/client-id where they embed
// the identity. Broadcast/multicast DA is never rewritten; a field
// changes only on exact match. Validation runs before any write: a
// truncated/malformed frame returns AT_TRANSLATE_INVALID untouched
// and the shell drops it rather than leaking the title MAC.
// DHCP broadcast flag preserved; non-zero UDP checksum recomputed
// when a DHCP field changes, zero stays zero. Up to two VLAN tags
// skipped. Not translated: IPv6 ND payloads, LLDP/WoL/discovery,
// fragmented IPv4 payloads, non-type-1 client identifiers.
#include "translate.h"

#include <string.h>

#define ETH_HDR_LEN 14
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_QINQ 0x88a8
#define ARP_LEN 28            /* Ethernet/IPv4 ARP body */
#define DHCP_FIXED_LEN 240    /* BOOTP fixed part + magic cookie */
#define DHCP_CHADDR_OFF 28
#define DHCP_OPTIONS_OFF 240
#define DHCP_OPT_PAD 0
#define DHCP_OPT_CLIENT_ID 61
#define DHCP_OPT_END 255
#define UDP_PORT_DHCP_SERVER 67
#define UDP_PORT_DHCP_CLIENT 68

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static int mac_is_unicast_identity(const uint8_t mac[6])
{
    int i, any = 0;
    if (mac[0] & 1)
        return 0; /* broadcast/multicast is not an identity */
    for (i = 0; i < 6; i++)
        any |= mac[i];
    return any != 0;
}

/* Everything the apply phase needs, filled by validation so a
 * truncated/malformed frame is rejected before any byte changes. */
typedef struct AtTranslatePlan {
    uint32_t payload_off;    /* first byte after Ethernet/VLAN header */
    int rewrite_addr;      /* SA (outbound) or DA (inbound) */
    int arp_sender;        /* outbound only */
    int arp_target;
    int dhcp;              /* DHCP/BOOTP payload present and valid */
    uint32_t udp_off;        /* valid when dhcp */
    uint32_t udp_len;        /* valid when dhcp */
    uint32_t dhcp_off;       /* valid when dhcp */
    uint32_t dhcp_len;       /* valid when dhcp */
    int dhcp_chaddr;
} AtTranslatePlan;

/* Walk DHCP options once. With apply=0 this only validates that no
 * option overruns the message; with apply=1 (after a successful
 * validation walk) it also rewrites matching client identifiers and
 * returns how many. Returns -1 on a malformed option area. */
static int dhcp_options_walk(uint8_t *d, uint32_t dlen,
                             const uint8_t from[6],
                             const uint8_t to[6], int apply)
{
    static const uint8_t cookie[4] = { 0x63, 0x82, 0x53, 0x63 };
    uint32_t i = DHCP_OPTIONS_OFF;
    int rewritten = 0;

    if (memcmp(d + 236, cookie, 4) != 0)
        return 0; /* plain BOOTP: no options to inspect */
    while (i < dlen) {
        uint8_t code = d[i];
        uint32_t olen;
        if (code == DHCP_OPT_PAD) {
            i++;
            continue;
        }
        if (code == DHCP_OPT_END)
            break;
        if (i + 2 > dlen)
            return -1;
        olen = d[i + 1];
        if (i + 2 + olen > dlen)
            return -1;
        /* Client identifier: only the type-1 (Ethernet) 7-byte form
         * embeds a MAC we own; opaque identifiers stay untouched. */
        if (code == DHCP_OPT_CLIENT_ID && olen == 7 &&
            d[i + 2] == 1 && (memcmp(d + i + 3, from, 6) == 0)) {
            if (apply)
                memcpy(d + i + 3, to, 6);
            rewritten++;
        }
        i += 2 + olen;
    }
    return rewritten;
}

static int validate(uint8_t *frame, uint32_t len, int outbound,
                    const uint8_t from[6],
                    AtTranslatePlan *plan)
{
    uint32_t type_off = 12;
    uint16_t ethertype;
    int tags = 0;

    memset(plan, 0, sizeof(*plan));
    if (len < ETH_HDR_LEN)
        return AT_TRANSLATE_INVALID;
    ethertype = be16(frame + type_off);
    while ((ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ) &&
           tags < 2) {
        if (len < type_off + 6)
            return AT_TRANSLATE_INVALID; /* truncated VLAN tag */
        ethertype = be16(frame + type_off + 4);
        type_off += 4;
        tags++;
    }
    plan->payload_off = type_off + 2;
    /* Outbound rewrites SA, inbound DA; exact match only, which is
     * also what keeps broadcast/multicast DA untouched inbound. */
    plan->rewrite_addr = (memcmp(frame + (outbound ? 6 : 0), from, 6) == 0);

    if (ethertype == ETHERTYPE_ARP) {
        const uint8_t *a = frame + plan->payload_off;
        if (len < plan->payload_off + ARP_LEN)
            return AT_TRANSLATE_INVALID;
        if (be16(a) != 1 || be16(a + 2) != ETHERTYPE_IPV4 ||
            a[4] != 6 || a[5] != 4)
            return 0; /* not Ethernet/IPv4 ARP: header only */
        if (outbound)
            plan->arp_sender = (memcmp(a + 8, from, 6) == 0);
        /* Target HA: outbound this only matches for gratuitous /
         * self-announcements (a request's zero or a reply's peer
         * target is left alone); inbound it is how a reply addressed
         * to the own MAC is handed to XNet as its title MAC. */
        plan->arp_target = (memcmp(a + 18, from, 6) == 0);
        return 0;
    }

    if (ethertype != ETHERTYPE_IPV4)
        return 0; /* IPv6 and everything else: header only */

    {
        const uint8_t *ip = frame + plan->payload_off;
        uint32_t ihl, total_len, ip_payload;
        uint16_t frag;
        const uint8_t *udp;
        uint32_t udp_len;
        uint8_t *d;
        uint32_t dlen;

        if (len < plan->payload_off + 20)
            return AT_TRANSLATE_INVALID;
        if ((ip[0] >> 4) != 4)
            return AT_TRANSLATE_INVALID;
        ihl = (uint32_t)(ip[0] & 0x0f) * 4;
        total_len = be16(ip + 2);
        if (ihl < 20 || total_len < ihl ||
            plan->payload_off + total_len > len)
            return AT_TRANSLATE_INVALID;
        if (ip[9] != 17)
            return 0; /* not UDP: header only */
        frag = be16(ip + 6);
        if (frag & 0x3fff)
            return 0; /* fragmented (MF/offset): payload opaque */
        ip_payload = total_len - ihl;
        if (ip_payload < 8)
            return AT_TRANSLATE_INVALID; /* UDP header truncated */
        udp = ip + ihl;
        udp_len = be16(udp + 4);
        if (udp_len < 8 || udp_len > ip_payload)
            return AT_TRANSLATE_INVALID;
        if (outbound) {
            if (be16(udp) != UDP_PORT_DHCP_CLIENT ||
                be16(udp + 2) != UDP_PORT_DHCP_SERVER)
                return 0; /* not DHCP client traffic */
        } else {
            if (be16(udp) != UDP_PORT_DHCP_SERVER ||
                be16(udp + 2) != UDP_PORT_DHCP_CLIENT)
                return 0; /* not DHCP server traffic */
        }
        d = frame + plan->payload_off + ihl + 8;
        dlen = udp_len - 8;
        if (dlen < DHCP_FIXED_LEN)
            return AT_TRANSLATE_INVALID; /* truncated BOOTP/DHCP */
        if (d[0] != (outbound ? 1 : 2) || d[1] != 1 ||
            d[2] != 6)
            return 0; /* not Ethernet BOOTP for this direction */
        if (dhcp_options_walk(d, dlen, from, from, 0) < 0)
            return AT_TRANSLATE_INVALID; /* option overruns the message */
        plan->dhcp = 1;
        plan->udp_off = plan->payload_off + ihl;
        plan->udp_len = udp_len;
        plan->dhcp_off = plan->udp_off + 8;
        plan->dhcp_len = dlen;
        plan->dhcp_chaddr = (memcmp(d + DHCP_CHADDR_OFF, from, 6) == 0);
        return 0;
    }
}

/* Word-wise ones-complement accumulation (BE32 == its BE16
 * halves mod 65535): identical result to the byte-pair loop,
 * still a full recompute. See nat.c csum_add. */
static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static uint32_t csum_add(uint32_t sum, const uint8_t *p, uint32_t len)
{
    uint64_t acc = sum;
    if (len >= 2 && ((uintptr_t)p & 3u) == 2u) {
        acc += be16(p);
        p += 2;
        len -= 2;
    }
    if (((uintptr_t)p & 1u) == 0u) {
        while (len >= 8) {
            acc += be32(p);
            acc += be32(p + 4);
            p += 8;
            len -= 8;
        }
        if (len >= 4) {
            acc += be32(p);
            p += 4;
            len -= 4;
        }
    }
    while (len >= 2) {
        acc += be16(p);
        p += 2;
        len -= 2;
    }
    if (len)
        acc += (uint32_t)p[0] << 8;
    while (acc >> 32)
        acc = (acc & 0xffffffffu) + (uint32_t)(acc >> 32);
    return (uint32_t)acc;
}

/* Recompute the UDP checksum after a DHCP field changed. A zero
 * checksum stays zero (legal for IPv4, and what the plugin's own
 * DHCP client sends); a computed zero is sent as 0xffff. */
static void udp_checksum_fix(uint8_t *frame, const AtTranslatePlan *plan)
{
    uint8_t *udp = frame + plan->udp_off;
    const uint8_t *ip = frame + plan->payload_off;
    uint32_t sum;
    uint16_t pseudo_tail[2];

    if (be16(udp + 6) == 0)
        return;
    put_be16(udp + 6, 0);
    pseudo_tail[0] = (uint16_t)17; /* zero byte + protocol */
    pseudo_tail[1] = (uint16_t)plan->udp_len;
    sum = csum_add(0, ip + 12, 8); /* source + destination */
    sum += pseudo_tail[0] + pseudo_tail[1];
    sum = csum_add(sum, udp, plan->udp_len);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    sum = (~sum) & 0xffff;
    put_be16(udp + 6, (uint16_t)(sum ? sum : 0xffff));
}

static int translate(uint8_t *frame, uint32_t len, int outbound,
                     const uint8_t title_mac[6],
                     const uint8_t own_mac[6])
{
    const uint8_t *from = outbound ? title_mac : own_mac;
    const uint8_t *to = outbound ? own_mac : title_mac;
    AtTranslatePlan plan;
    int count = 0;

    if (!frame || !title_mac || !own_mac)
        return AT_TRANSLATE_INVALID;
    if (!mac_is_unicast_identity(title_mac) ||
        !mac_is_unicast_identity(own_mac))
        return AT_TRANSLATE_INVALID;
    if (validate(frame, len, outbound, from, &plan) != 0)
        return AT_TRANSLATE_INVALID; /* untouched: validation wrote nothing */
    if ((memcmp(title_mac, own_mac, 6) == 0))
        return 0;

    if (plan.rewrite_addr) {
        memcpy(frame + (outbound ? 6 : 0), to, 6);
        count++;
    }
    if (plan.arp_sender) {
        memcpy(frame + plan.payload_off + 8, to, 6);
        count++;
    }
    if (plan.arp_target) {
        memcpy(frame + plan.payload_off + 18, to, 6);
        count++;
    }
    if (plan.dhcp) {
        int dhcp_changed = 0;
        if (plan.dhcp_chaddr) {
            /* Only the 6 MAC bytes; chaddr padding stays as sent. */
            memcpy(frame + plan.dhcp_off + DHCP_CHADDR_OFF, to,
                   6);
            count++;
            dhcp_changed = 1;
        }
        /* Second walk: validation already proved the option area
         * well-formed, so this cannot fail. The broadcast flag at
         * DHCP offset 10 is deliberately never touched. */
        {
            int n = dhcp_options_walk(frame + plan.dhcp_off,
                                      plan.dhcp_len, from, to, 1);
            if (n > 0) {
                count += n;
                dhcp_changed = 1;
            }
        }
        if (dhcp_changed)
            udp_checksum_fix(frame, &plan);
    }
    return count;
}

int at_translate_outbound(uint8_t *frame, uint32_t len,
                          const uint8_t title_mac[6],
                          const uint8_t own_mac[6])
{
    return translate(frame, len, 1, title_mac, own_mac);
}

int at_translate_inbound(uint8_t *frame, uint32_t len,
                         const uint8_t title_mac[6],
                         const uint8_t own_mac[6])
{
    return translate(frame, len, 0, title_mac, own_mac);
}
