// SPDX-License-Identifier: GPL-3.0-or-later
#include "nat.h"
#include <string.h>

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}
static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
/* Ones-complement accumulation, word-wise. A BE32 word is
 * congruent to its two BE16 halves mod 65535 (2^16 == 1), so
 * accumulating BE32 words in 64 bits and folding at the end
 * gives the identical checksum to the byte-pair loop for every
 * input (tests/bench_opt.c selfcheck: exact, len 0..2048).
 * This is NOT incremental checksum: callers still recompute
 * over the whole payload, which sim S8 requires (title/phone
 * checksum-offload garbage must be repaired, not adjusted).
 * The 2-mod-4 prologue keeps wide loads word-aligned in the
 * common frame layout (eth+ihl puts L4 at frame+34); odd
 * pointers take the old byte-pair loop. PPC loop body goes
 * 9 insns/8B -> 10 insns/16B (xsdk gcc -mcpu=cell -O3). */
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
static uint16_t csum_finish(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)~sum;
}
static void ip_checksum_fix(uint8_t *ip, uint32_t ihl)
{
	put_be16(ip + 10, 0);
	put_be16(ip + 10, csum_finish(csum_add(0, ip, ihl)));
}
/* Full L4 checksum recompute (TCP/UDP). UDP zero stays zero. */
static void l4_checksum_fix(uint8_t *ip, uint32_t ihl, uint32_t total_len)
{
	uint8_t *l4 = ip + ihl;
	uint32_t l4_len = total_len - ihl;
	uint8_t proto = ip[9];
	uint16_t csum_off = proto == 6 ? 16 : 6;
	uint32_t sum;
	if (proto != 6 && proto != 17)
		return;
	if (l4_len < (uint32_t)(csum_off + 2))
		return;
	if (proto == 17 && be16(l4 + 6) == 0)
		return;
	put_be16(l4 + csum_off, 0);
	sum = csum_add(0, ip + 12, 8);
	sum += proto;
	sum += l4_len;
	sum = csum_add(sum, l4, l4_len);
	{
		uint16_t c = csum_finish(sum);
		put_be16(l4 + csum_off, c ? c : 0xffffu);
	}
}


static bool ip_is_rfc1918(uint32_t ip){
 uint8_t a=(uint8_t)(ip>>24), b=(uint8_t)(ip>>16);
 if(a==10) return true;
 if(a==172 && b>=16 && b<=31) return true;
 if(a==192 && b==168) return true;
 if(a==100 && b>=64 && b<=127) return true; /* CGNAT LANs */
 return false;
}
static bool ip_is_apipa2(uint32_t ip){ return (ip>>16)==0xa9feu; }
static bool mask_contiguous(uint32_t m){ return m && ((~m+1u)&~m)==0; }
static bool ip_host_ok(uint32_t ip, uint32_t mask){
 if(!ip || ip==0xffffffffu || ip_is_apipa2(ip)) return false;
 if(mask && mask_contiguous(mask)){
   uint32_t h=ip & ~mask;
   if(h==0 || h==~mask) return false;
 }
 return true;
}
static void clamp_mss_ex(uint8_t *frame, uint32_t ihl, uint32_t total, AtNatState *st, uint16_t *oldv, uint16_t *newv){
 if(oldv) *oldv=0;
 if(newv) *newv=0;
 uint8_t *tcp; uint32_t thl, oi;
 if(total < ihl+20) return;
 tcp=frame+14+ihl; thl=(uint32_t)(tcp[12]>>4)*4u;
 if(!(tcp[13]&0x02u) || thl<20 || ihl+thl>total) return;
 oi=20;
 while(oi+1<thl){
  uint8_t kind=tcp[oi];
  if(kind==0) break;
  if(kind==1){ oi++; continue; }
  if(oi+2>thl || tcp[oi+1]<2 || oi+tcp[oi+1]>thl) break;
  if(kind==2 && tcp[oi+1]==4 && be16(tcp+oi+2)>1360u){
    if(oldv) *oldv=be16(tcp+oi+2);
    if(newv) *newv=1360u;
    put_be16(tcp+oi+2,1360u); if(st) st->tx_mss_clamped++;
  }
  oi+=tcp[oi+1];
 }
}
static void clamp_mss(uint8_t *frame, uint32_t ihl, uint32_t total, AtNatState *st){
 clamp_mss_ex(frame,ihl,total,st,NULL,NULL);
}
static void icmp_checksum_fix(uint8_t *ip, uint32_t ihl, uint32_t total){
 uint8_t *icmp=ip+ihl; uint32_t len;
 if(ip[9]!=1 || total<ihl+4) return;
 len=total-ihl;
 put_be16(icmp+2,0);
 put_be16(icmp+2, csum_finish(csum_add(0,icmp,len)));
}
bool at_nat_identity_valid(uint32_t title_ip, uint32_t gw, uint32_t dns,
			   uint32_t phone_ip, uint32_t phone_mask){
 /* v7.2 R8: legit public/ISP DNS and /16 gateway accepted. */
 if(!ip_is_rfc1918(title_ip) || !ip_host_ok(title_ip,0xffff0000u)) return false;
 if(phone_ip && phone_mask && (title_ip&phone_mask)==(phone_ip&phone_mask)) return false;
 if(gw && (!ip_is_rfc1918(gw) || !ip_host_ok(gw,0xffff0000u) ||
	   (gw&0xffff0000u)!=(title_ip&0xffff0000u) || gw==title_ip)) return false;
 if(dns && (!ip_host_ok(dns,0) || (dns>>28)==0xEu || (dns>>24)==127 ||
	    dns==title_ip)) return false;
 return true;
}
/* v7.3 F1 gate lifecycle. Close reasons are counted separately;
 * repeat counts reset on every close so the next Ethernet-in
 * DISCOVER/ARP is suppressed first again. */
static void gate_close(AtNatState *st, uint32_t *counter)
{
 if (st->dhcp_gate_open || st->arp_gate_open)
  (*counter)++;
 st->dhcp_gate_open=false; st->arp_gate_open=false;
 st->dhcp_discover_count=0; st->arp_gw_count=0;
 st->dhcp_suppressed_len=0; st->dhcp_suppressed_ms=0;
}
static bool age_gt(uint32_t now_ms, uint32_t then_ms, uint32_t ttl)
{
 int32_t age=(int32_t)(now_ms-then_ms);
 return age > (int32_t)ttl;
}
bool at_nat_gate_fresh(const AtNatState *st, uint32_t now_ms)
{
 return (st->dhcp_gate_open &&
   !age_gt(now_ms,st->dhcp_gate_last_ms,AT_NAT_GATE_TTL_MS)) ||
  (st->arp_gate_open &&
   !age_gt(now_ms,st->arp_gate_last_ms,AT_NAT_GATE_TTL_MS));
}
bool at_nat_title_phone_fresh(const AtNatState *st, uint32_t now_ms)
{
 return st->cfg.title_phone_ip && !st->bypass_blocked &&
  !age_gt(now_ms,st->title_phone_ms,AT_NAT_TITLE_PHONE_BYPASS_MS);
}
bool at_nat_lan_recent(const AtNatState *st, uint32_t now_ms,
		       uint32_t window_ms)
{
 return st->lan_seen && !age_gt(now_ms,st->lan_last_ms,window_ms);
}
void at_nat_note_lan_frame(AtNatState *st, uint32_t now_ms)
{
 st->lan_seen=true; st->lan_last_ms=now_ms;
}
/* LAN-identity success: title is demonstrably back on the LAN,
 * so phone-lease/gate bypasses end immediately (replug race). */
static void lan_success(AtNatState *st, uint32_t now_ms)
{
 at_nat_note_lan_frame(st,now_ms);
 gate_close(st,&st->tx_gate_close_lan);
 /* Bypass closes now; lease record kept (RELEASE/L2 cleanup)
  * until expiry/session, but earns no bypass while blocked. */
 st->bypass_blocked=true;
}
void at_nat_gate_close_eth_up(AtNatState *st, uint32_t now_ms)
{
 (void)now_ms;
 gate_close(st,&st->tx_gate_close_eth_up);
 st->bypass_blocked=true;
}
static void gate_expire(AtNatState *st, uint32_t now_ms)
{
 bool expired=false;
 if (st->dhcp_gate_open &&
     age_gt(now_ms,st->dhcp_gate_last_ms,AT_NAT_GATE_TTL_MS)) {
  st->dhcp_gate_open=false; expired=true;
  st->dhcp_discover_count=0;
 }
 if (st->arp_gate_open &&
     age_gt(now_ms,st->arp_gate_last_ms,AT_NAT_GATE_TTL_MS)) {
  st->arp_gate_open=false; expired=true;
  st->arp_gw_count=0;
 }
 if (expired) st->tx_gate_close_expired++;
 if (st->cfg.title_phone_ip &&
     age_gt(now_ms,st->title_phone_ms,AT_NAT_TITLE_PHONE_TTL_MS)) {
  st->cfg.title_phone_ip=0; st->title_phone_ms=0;
  st->tx_title_phone_expired++;
 }
}
void at_nat_tx_failed(AtNatState *st)
{
 if (st->pending_tcp53 && st->tx_tcp53_nat) st->tx_tcp53_nat--;
 if (st->pending_l2_da && st->tx_l2_da_rewritten)
  st->tx_l2_da_rewritten--;
 if (st->pending_arp_da && st->tx_arp_da_rewritten)
  st->tx_arp_da_rewritten--;
 st->pending_tcp53=st->pending_l2_da=st->pending_arp_da=false;
 st->bypass_blocked=false;
}
void at_nat_session_end(AtNatState *st){
 memset(st->map,0,sizeof st->map);
 gate_close(st,&st->tx_gate_close_session);
 st->cfg.title_phone_ip=0; st->dhcp_tentative_ip=0;
 st->title_phone_ms=0; st->title_phone_out_ms=0;
 st->dhcp_xid_outstanding=0;
 st->cfg.phone_ip=0; st->cfg.phone_gw=0; st->cfg.phone_dns=0;
 st->cfg.phone_mask=0; st->cfg.gw_mac_known=false;
 st->subnet_overlap=false;
 st->dhcp_tentative_ms=0;
 st->pending_tcp53=st->pending_l2_da=st->pending_arp_da=false;
 /* Cumulative diag counters retained across sessions (read
  * deltas); per-session gate/repeat/suppressed state resets.
  * last_phone_* retained so X->0->Y flush logic sees change. */
}
void at_nat_init(AtNatState *st, const AtNatConfig *cfg)
{
	memset(st, 0, sizeof *st);
	if (cfg)
		st->cfg = *cfg;
}

void at_nat_set_phone(AtNatState *st, uint32_t phone_ip,
		      uint32_t phone_gw, uint32_t phone_dns,
		      uint32_t phone_mask, const uint8_t own_mac[6],
		      const uint8_t gw_mac[6], bool gw_mac_known)
{
	/* v7.1: any lease/gw transition incl. through 0 flushes
	 * mappings + title_phone_ip (X->0->Y bypass). Same lease
	 * re-sync (every poll) is a no-op for state. */
	bool changed = false;
	if (phone_ip == 0 && st->cfg.phone_ip != 0)
		changed = true; /* session end via sync */
	if (phone_ip && st->last_phone_ip &&
	    (phone_ip != st->last_phone_ip ||
	     (phone_gw && st->last_phone_gw &&
	      phone_gw != st->last_phone_gw)))
		changed = true;
	if (phone_ip && st->cfg.phone_ip &&
	    phone_ip != st->cfg.phone_ip)
		changed = true;
	if (changed) {
		memset(st->map, 0, sizeof st->map);
		gate_close(st, &st->tx_gate_close_session);
		st->cfg.title_phone_ip = 0; st->title_phone_ms = 0;
		st->dhcp_tentative_ip = 0;
		st->dhcp_xid_outstanding = 0;
	}
	if (phone_ip && st->cfg.phone_ip == phone_ip) {
		if (phone_mask && st->cfg.phone_mask &&
		    phone_mask != st->cfg.phone_mask) {
			memset(st->map, 0, sizeof st->map);
			if (st->cfg.title_phone_ip &&
			    (st->cfg.title_phone_ip & phone_mask) !=
				    (phone_ip & phone_mask))
				st->cfg.title_phone_ip = 0;
			st->dhcp_tentative_ip = 0;
		}
		if (phone_dns && st->cfg.phone_dns &&
		    phone_dns != st->cfg.phone_dns)
			memset(st->map, 0, sizeof st->map);
	}
	if (phone_ip) {
		st->last_phone_ip = phone_ip;
		if (phone_gw) st->last_phone_gw = phone_gw;
		if (phone_mask) st->last_phone_mask = phone_mask;
		if (phone_dns) st->last_phone_dns = phone_dns;
	}
	st->cfg.phone_ip = phone_ip;
	st->cfg.phone_gw = phone_gw;
	st->cfg.phone_dns = phone_dns;
	st->cfg.phone_mask = phone_mask;
	if (own_mac)
		memcpy(st->cfg.own_mac, own_mac, 6);
	/* Only overwrite gw_mac when shell knows it; never clobber
	 * ARP-learned MAC with unknown/zero sync. */
	if (gw_mac_known && gw_mac) {
		memcpy(st->cfg.gw_mac, gw_mac, 6);
		st->cfg.gw_mac_known = true;
	} else if (!phone_ip) {
		st->cfg.gw_mac_known = false;
	}
	/* Subnet overlap: phone subnet == title LAN subnet */
	st->subnet_overlap = false;
	if (phone_ip && phone_mask && st->cfg.title_ip) {
		uint32_t tm = st->cfg.title_mask ? st->cfg.title_mask
						 : 0xffffff00u;
		uint32_t m = phone_mask & tm;
		if (m && (phone_ip & m) == (st->cfg.title_ip & m) &&
		    (phone_ip & phone_mask) ==
			    (st->cfg.title_ip & phone_mask))
			st->subnet_overlap = true;
	}
}

uint32_t at_nat_mapping_count(const AtNatState *st)
{
	uint32_t n = 0, i;
	for (i = 0; i < AT_NAT_MAPPINGS; i++)
		if (st->map[i].used)
			n++;
	return n;
}

void at_nat_expire(AtNatState *st, uint32_t now_ms)
{
	uint32_t i;
	gate_expire(st, now_ms);
	for (i = 0; i < AT_NAT_MAPPINGS; i++) {
		uint32_t timeout;
		if (!st->map[i].used)
			continue;
		/* v7 per-proto timeouts: TCP long-lived, UDP medium,
		 * ICMP/generic short. Uniform 120 s killed idle TCP. */
		timeout = st->map[i].proto == 6 ? 3600000u :
			st->map[i].proto == 17 ? 300000u : 60000u;
		if (		    (int32_t)(now_ms - st->map[i].last_ms) >
			    (int32_t)timeout)
			st->map[i].used = false;
	}
}

/* Parse Ethernet/IPv4 header; returns payload offset or 0. */
static uint32_t ip_header(const uint8_t *f, uint32_t len,
			  uint32_t *ihl, uint32_t *total_len)
{
	uint32_t h;
	if (len < 14 + 20 || be16(f + 12) != 0x0800)
		return 0;
	if ((f[14] >> 4) != 4)
		return 0;
	h = (uint32_t)(f[14] & 0x0f) * 4;
	if (h < 20 || 14 + h > len)
		return 0;
	*total_len = be16(f + 16);
	if (*total_len < h || 14 + *total_len > len)
		return 0;
	*ihl = h;
	return 14;
}

bool at_frame_classify(const uint8_t *frame, uint32_t len,
		       AtFrameInfo *out)
{
	uint32_t ihl, total;
	memset(out, 0, sizeof *out);
	if (!frame || len < 14)
		return false;
	out->ethertype = be16(frame + 12);
	out->is_bcast = frame[0] == 0xff && frame[1] == 0xff &&
			frame[2] == 0xff && frame[3] == 0xff &&
			frame[4] == 0xff && frame[5] == 0xff;
	out->is_mcast = !out->is_bcast && (frame[0] & 1u);
	if (out->ethertype == 0x0806) {
		out->is_arp = true;
		if (len >= 42 && be16(frame + 14) == 1 &&
		    be16(frame + 16) == 0x0800 &&
		    frame[18] == 6 && frame[19] == 4) {
			out->arp_opcode = be16(frame + 20);
			memcpy(out->arp_sender_mac, frame + 22, 6);
			out->arp_sender_ip = be32(frame + 28);
			out->arp_target_ip = be32(frame + 38);
			out->src_ip = out->arp_sender_ip;
			out->dst_ip = out->arp_target_ip;
		}
		return true;
	}
	if (!ip_header(frame, len, &ihl, &total))
		return out->ethertype != 0x0800;
	out->ip_proto = frame[23];
	out->src_ip = be32(frame + 26);
	out->dst_ip = be32(frame + 30);
	if ((out->ip_proto == 6 || out->ip_proto == 17) &&
	    total >= ihl + 4) {
		const uint8_t *l4 = frame + 14 + ihl;
		out->src_port = be16(l4);
		out->dst_port = be16(l4 + 2);
		if (out->ip_proto == 17 &&
		    ((out->src_port == 68 && out->dst_port == 67) ||
		     (out->src_port == 67 && out->dst_port == 68))) {
			out->is_dhcp = true;
			if (total >= ihl + 8 + 240) {
				const uint8_t *d = l4 + 8;
				out->dhcp_op = d[0];
				out->dhcp_xid = be32(d + 4);
				out->dhcp_ciaddr = be32(d + 12);
				memcpy(out->dhcp_chaddr, d + 28, 6);
				/* option 53 scan */
				if (be32(d + 236) == 0x63825363u) {
					uint32_t i = 240;
					uint32_t dlen = total - ihl - 8;
					while (i + 1 < dlen) {
						uint8_t code = d[i];
						if (code == 255)
							break;
						if (code == 0) {
							i++;
							continue;
						}
						if (i + 2 + d[i + 1] > dlen)
							break;
						if (code == 53 && d[i + 1] >= 1 &&
						    !out->dhcp_msgtype)
							out->dhcp_msgtype = d[i + 2];
						if (code == 50 && d[i + 1] >= 4)
							out->dhcp_opt50 = be32(d + i + 2);
						if (code == 54 && d[i + 1] >= 4)
							out->dhcp_opt54 = be32(d + i + 2);
						i += 2 + d[i + 1];
					}
				}
			}
		}
		if (out->src_port == 53 || out->dst_port == 53)
			out->is_dns = true;
	}
	return true;
}


bool at_frame_classify_lite(const uint8_t *frame, uint32_t len,
			    AtFrameInfo *out)
{
	uint32_t ihl, total;
	memset(out, 0, sizeof *out);
	if (!frame || len < 14)
		return false;
	out->ethertype = be16(frame + 12);
	out->is_bcast = frame[0] == 0xff && frame[5] == 0xff;
	out->is_mcast = !out->is_bcast && (frame[0] & 1u);
	if (out->ethertype == 0x0806) {
		out->is_arp = true;
		return true;
	}
	if (!ip_header(frame, len, &ihl, &total))
		return out->ethertype != 0x0800;
	out->ip_proto = frame[23];
	out->src_ip = be32(frame + 26);
	out->dst_ip = be32(frame + 30);
	if ((out->ip_proto == 6 || out->ip_proto == 17) &&
	    total >= ihl + 4) {
		const uint8_t *l4 = frame + 14 + ihl;
		out->src_port = be16(l4);
		out->dst_port = be16(l4 + 2);
		if (out->ip_proto == 17 &&
		    ((out->src_port == 68 && out->dst_port == 67) ||
		     (out->src_port == 67 && out->dst_port == 68)))
			out->is_dhcp = true;
		if (out->src_port == 53 || out->dst_port == 53)
			out->is_dns = true;
	}
	return true;
}
static bool ip_is_private_unicast(uint32_t ip)
{
	return ip_is_rfc1918(ip) && ip_host_ok(ip, 0);
}

/* v7: force-revert proof showed title_ip learned but gw/dns stayed
 * 0.0.0.0 (only LAN FTP traffic, no off-LAN/DNS frame to learn
 * from). Seed subnet .1 as assumed gw/dns the moment title_ip is
 * known; observed values always overwrite assumed ones. */
static void seed_assumed_gw_dns(AtNatState *st)
{
	AtNatConfig *c = &st->cfg;
	uint32_t base;
	if (!c->title_ip || (c->title_ip & 0xffu) == 1u)
		return;
	base = (c->title_ip & 0xffffff00u) | 1u;
	if (!c->title_gw) {
		c->title_gw = base;
		c->title_gw_assumed = true;
		st->learn_assumed_gw_dns++;
	}
	if (!c->title_dns) {
		c->title_dns = base;
		c->title_dns_assumed = true;
	}
}
static bool ip_in_phone_subnet(const AtNatConfig *c, uint32_t ip)
{
	return c->phone_ip && c->phone_mask && ip &&
		(ip & c->phone_mask) == (c->phone_ip & c->phone_mask);
}
static bool ip_is_apipa(uint32_t ip)
{
	return (ip >> 16) == 0xa9feu;
}
static bool tentative_fresh(AtNatState *st, uint32_t now_ms)
{
	if (st->dhcp_tentative_ip && st->dhcp_tentative_ms &&
	    (int32_t)(now_ms - st->dhcp_tentative_ms) > 30000)
		st->dhcp_tentative_ip = 0;
	return st->dhcp_tentative_ip != 0;
}
static void learn(AtNatState *st, const AtFrameInfo *fi,
		  const uint8_t *frame, uint32_t now_ms)
{
	(void)tentative_fresh(st, now_ms);
	AtNatConfig *c = &st->cfg;
	bool sa_title = memcmp(frame + 6, c->title_mac, 6) == 0;
	if (c->title_ip && !ip_in_phone_subnet(c, c->title_ip))
		seed_assumed_gw_dns(st);
	if (fi->is_arp) {
		/* v7.1 sender-checked: SA and payload sender MAC
		 * must both be title_mac. LAN peer cannot relearn. */
		if (!sa_title ||
		    memcmp(fi->arp_sender_mac, c->title_mac, 6) != 0) {
			if (fi->arp_opcode == 1) st->learn_reject++;
			return;
		}
		if (fi->arp_opcode == 1 &&
		    ip_is_private_unicast(fi->arp_sender_ip) &&
		    fi->arp_sender_ip != c->phone_ip) {
			if (ip_in_phone_subnet(c, fi->arp_sender_ip)) {
				/* Only accept if it is the ACKed /
				 * tentative lease or none known yet
				 * and sender is title (checked). */
				if (!c->title_phone_ip ||
				    fi->arp_sender_ip == c->title_phone_ip ||
				    fi->arp_sender_ip == st->dhcp_tentative_ip) {
					c->title_phone_ip = fi->arp_sender_ip;
					st->title_phone_ms = now_ms;
				}
				else
					st->learn_reject++;
				return;
			}
			if (!ip_is_apipa(fi->arp_sender_ip) &&
			    fi->arp_sender_ip != c->title_ip &&
			    !st->subnet_overlap) {
				if (c->title_ip &&
				    (fi->arp_sender_ip & 0xffffff00u) !=
					    (c->title_ip & 0xffffff00u)) {
					c->title_gw = 0; c->title_dns = 0;
					c->title_gw_assumed = false;
					c->title_dns_assumed = false;
				}
				c->title_ip = fi->arp_sender_ip;
				st->learn_title_ip++;
				seed_assumed_gw_dns(st);
			}
			if (fi->arp_target_ip && fi->arp_target_ip != c->title_ip &&
			    (fi->arp_target_ip & 0xffffff00u) ==
				    (c->title_ip & 0xffffff00u) &&
			    ((fi->arp_target_ip & 0xffu) == 1u ||
			     fi->arp_target_ip == c->title_dns) &&
			    (!c->title_gw || c->title_gw_assumed)) {
				bool was_assumed = c->title_gw_assumed;
				c->title_gw = fi->arp_target_ip;
				/* S15: asking for seeded .1 does
				 * not prove it; keep assumed flag
				 * so proxy counter stays honest. */
				c->title_gw_assumed = was_assumed &&
					fi->arp_target_ip ==
						((c->title_ip & 0xffffff00u) | 1u);
				st->learn_title_gw++;
			}
		}
		return;
	}
	if (fi->ethertype != 0x0800)
		return;
	if (!sa_title) {
		if (fi->is_dns || ip_is_private_unicast(fi->src_ip))
			st->learn_reject++;
		return;
	}
	if (ip_is_private_unicast(fi->src_ip) &&
	    fi->src_ip != c->phone_ip && !ip_is_apipa(fi->src_ip) &&
	    !ip_in_phone_subnet(c, fi->src_ip)) {
		if (fi->src_ip != c->title_ip) {
			if (c->title_ip &&
			    (fi->src_ip & 0xffffff00u) !=
				    (c->title_ip & 0xffffff00u)) {
				c->title_gw = 0; c->title_dns = 0;
				c->title_gw_assumed = false;
				c->title_dns_assumed = false;
			}
			c->title_ip = fi->src_ip;
			st->learn_title_ip++;
			seed_assumed_gw_dns(st);
		}
	} else if (fi->src_ip && !ip_in_phone_subnet(c, fi->src_ip) &&
		   fi->src_ip != c->title_ip && !fi->is_dhcp) {
		/* public/APIPA src from title SA: never identity */
		if (!ip_is_rfc1918(fi->src_ip))
			st->learn_reject++;
	}
	if (ip_in_phone_subnet(c, fi->src_ip) &&
	    fi->src_ip != c->phone_ip) {
		if (!c->title_phone_ip ||
		    fi->src_ip == c->title_phone_ip ||
		    fi->src_ip == st->dhcp_tentative_ip) {
			c->title_phone_ip = fi->src_ip;
			st->title_phone_ms = now_ms;
		}
		else
			st->learn_reject++;
	}
	/* R7: DNS learn only from LAN title_ip; a phone-subnet
	 * title querying phone_gw must not overwrite/persist
	 * title_dns with the phone gateway. */
	if (fi->is_dns && fi->dst_port == 53 && fi->dst_ip &&
	    c->title_phone_ip && fi->src_ip == c->title_phone_ip)
		st->learn_reject++;
	if (fi->is_dns && fi->dst_port == 53 && fi->dst_ip &&
	    fi->src_ip == c->title_ip &&
	    fi->dst_ip != c->phone_gw && fi->dst_ip != c->phone_dns &&
	    !ip_in_phone_subnet(c, fi->dst_ip) &&
	    ip_host_ok(fi->dst_ip, 0) && (fi->dst_ip >> 28) != 0xEu &&
	    (!c->title_dns || c->title_dns_assumed)) {
		c->title_dns = fi->dst_ip;
		c->title_dns_assumed = false;
		st->learn_title_dns++;
	}
	/* R7: gw MAC learn only when dst IS the known/plausible
	 * gateway (title_gw/title_dns, same subnet); any off-/24
	 * dst DA (LAN peer, /16 host) must not poison it. */
	if (c->title_ip && fi->src_ip == c->title_ip && fi->dst_ip &&
	    c->title_gw && fi->dst_ip == c->title_gw &&
	    (fi->dst_ip & 0xffff0000u) == (c->title_ip & 0xffff0000u) &&
	    !(frame[0] & 1u) && memcmp(frame, c->title_mac, 6) != 0 &&
	    memcmp(frame, c->own_mac, 6) != 0) {
		if (!c->title_gw_mac_known ||
		    memcmp(c->title_gw_mac, frame, 6) != 0) {
			memcpy(c->title_gw_mac, frame, 6);
			c->title_gw_mac_known = true;
		}
	}
}

static AtNatMapping *map_find(AtNatState *st, uint8_t proto,
			      uint16_t local_port, uint32_t remote_ip,
			      uint16_t remote_port)
{
	uint32_t i;
	/* Last-flow cache: established flows repeat, and a hit deep
	 * in the 256-entry table otherwise costs a full scan per
	 * packet. The cached entry is revalidated against the full
	 * key, so expiry/eviction/session flush (incl. the shell's
	 * direct map memset) can only cause a miss, never a wrong
	 * mapping. Keys are unique in the table (create runs only
	 * after a find miss), so a validated hit is the same entry
	 * the scan would return. */
	{
		AtNatMapping *m = &st->map[st->map_cache_out &
					   (AT_NAT_MAPPINGS - 1u)];
		if (m->used && m->proto == proto &&
		    m->local_port == local_port &&
		    m->remote_ip == remote_ip &&
		    m->remote_port == remote_port)
			return m;
	}
	for (i = 0; i < AT_NAT_MAPPINGS; i++) {
		AtNatMapping *m = &st->map[i];
		if (m->used && m->proto == proto &&
		    m->local_port == local_port &&
		    m->remote_ip == remote_ip &&
		    m->remote_port == remote_port) {
			st->map_cache_out = (uint16_t)i;
			return m;
		}
	}
	return NULL;
}

static AtNatMapping *map_create(AtNatState *st, uint8_t proto,
				uint16_t local_port, uint32_t remote_ip,
				uint32_t wire_remote_ip,
				uint16_t remote_port, uint32_t now_ms)
{
	uint32_t i;
	for (i = 0; i < AT_NAT_MAPPINGS; i++) {
		if (!st->map[i].used) {
			AtNatMapping *m = &st->map[i];
			memset(m, 0, sizeof *m);
			m->used = true; m->proto = proto;
			m->local_port = local_port;
			m->remote_ip = remote_ip;
			m->wire_remote_ip = wire_remote_ip;
			m->remote_port = remote_port;
			m->last_ms = now_ms;
			st->tx_map_created++;
			st->map_cache_out = (uint16_t)i;
			return m;
		}
	}
	/* Full: evict by score: expired > UDP/ICMP/generic idle >
	 * oldest TCP without recent inbound. Never preferentially
	 * evict live TCP. Future timestamps (clock step) age=0. */
	{
		uint32_t best = 0; int64_t best_score = -1;
		for (i = 0; i < AT_NAT_MAPPINGS; i++) {
			AtNatMapping *o = &st->map[i];
			int32_t age = (int32_t)(now_ms - o->last_ms);
			uint32_t timeout = o->proto == 6 ? 3600000u :
				o->proto == 17 ? 300000u : 60000u;
			int64_t score;
			if (age < 0) age = 0;
			/* P2 idle-first: age dominates; expired
			 * bonus, then small non-TCP/no-inbound
			 * tie-breaks (never evict 1 s UDP over
			 * 59 min idle TCP). */
			score = (int64_t)age * 4;
			if ((uint32_t)age > timeout) score += (int64_t)1 << 40;
			else if (o->proto != 6) score += 2;
			else if (o->packets_in == 0) score += 1;
			if (score > best_score) { best_score = score; best = i; }
		}
		st->tx_map_evicted++;
		{
			AtNatMapping *m = &st->map[best];
			memset(m, 0, sizeof *m);
			m->used = true; m->proto = proto;
			m->local_port = local_port;
			m->remote_ip = remote_ip;
			m->wire_remote_ip = wire_remote_ip;
			m->remote_port = remote_port;
			m->last_ms = now_ms;
			st->tx_map_created++;
			st->map_cache_out = (uint16_t)best;
			return m;
		}
	}
}

/* Build identity-preserving DHCP OFFER/ACK to the title.
 * yiaddr = title_ip (or requested IP if title_ip unknown),
 * gateway/DNS = title gateway/DNS, server id = title gateway,
 * server MAC = own_mac. Frame DA title_mac, broadcast IP. */
static uint32_t build_dhcp_answer_ex(AtNatState *st, const uint8_t *req,
				  uint32_t req_len, uint8_t *buf,
				  uint32_t cap, bool phone_inform)
{
	AtNatConfig *c = &st->cfg;
	uint32_t ihl, total;
	uint32_t yiaddr = c->title_ip;
	uint32_t gw = c->title_gw;
	uint32_t dns = c->title_dns ? c->title_dns : gw;
	uint32_t mask = c->title_mask ? c->title_mask : 0xffffff00u;
	uint8_t msgtype = 2, reqtype = 0;
	uint32_t xid, ciaddr, opt50 = 0, opt54 = 0;
	const uint8_t *d;
	uint32_t dlen, i;
	uint8_t opts[96];
	uint32_t olen = 0, bootp_len, frame_len;
	bool nak = false;
	if (phone_inform) {
		/* R3: INFORM from phone-subnet src gets phone
		 * gw/dns/mask, never LAN config. */
		gw = c->phone_gw;
		dns = c->phone_dns ? c->phone_dns : gw;
		mask = c->phone_mask ? c->phone_mask : 0xffffff00u;
		yiaddr = 0;
	}
	if (!ip_header(req, req_len, &ihl, &total))
		return 0;
	d = req + 14 + ihl + 8;
	dlen = total - ihl - 8;
	if (dlen < 240 || d[0] != 1)
		return 0;
	xid = be32(d + 4);
	ciaddr = be32(d + 12);
	if (be32(d + 236) == 0x63825363u) {
		i = 240;
		while (i + 1 < dlen) {
			uint8_t code = d[i];
			if (code == 255) break;
			if (code == 0) { i++; continue; }
			if (i + 2 + d[i + 1] > dlen) break;
			if (code == 53 && d[i + 1] >= 1 && !reqtype)
				reqtype = d[i + 2]; /* first wins */
			if (code == 50 && d[i + 1] >= 4)
				opt50 = be32(d + i + 2);
			if (code == 54 && d[i + 1] >= 4)
				opt54 = be32(d + i + 2);
			i += 2 + d[i + 1];
		}
	}
	/* Never identity-answer a REQUEST selecting another server */
	if (reqtype == 3 && opt54 && c->title_gw && opt54 != c->title_gw &&
	    opt54 != c->phone_gw)
		return 0;
	if (!c->title_ip && ciaddr &&
	    at_nat_identity_valid(ciaddr, 0, 0, c->phone_ip ? c->phone_ip : st->last_phone_ip, c->phone_mask ? c->phone_mask : st->last_phone_mask)) {
		c->title_ip = ciaddr;
		yiaddr = ciaddr;
		st->learn_title_ip++;
		seed_assumed_gw_dns(st);
		gw = c->title_gw;
		dns = c->title_dns ? c->title_dns : gw;
	}
	if (reqtype == 3) {
		msgtype = 5;
		/* NAK on opt50 mismatch when identity known */
		if (opt50 && c->title_ip && opt50 != c->title_ip &&
		    !(c->phone_mask && (opt50 & c->phone_mask) ==
			      (c->phone_ip & c->phone_mask)))
			nak = true;
		if (opt50 && !ip_host_ok(opt50, mask) &&
		    !at_nat_identity_valid(opt50, 0, 0, 0, 0))
			nak = true;
	} else if (reqtype == 8) {
		msgtype = 5; /* INFORM ACK, yiaddr 0 below */
	} else if (reqtype == 1) {
		msgtype = 2;
	} else {
		return 0;
	}
	if (nak) {
		msgtype = 6;
		yiaddr = 0;
		gw = c->title_gw ? c->title_gw
				 : ((c->title_ip & 0xffffff00u) | 1u);
	} else if (reqtype == 8) {
		yiaddr = 0;
		if (!gw && c->title_ip)
			gw = (c->title_ip & 0xffffff00u) | 1u;
		if (!gw) return 0;
		if (!dns) dns = gw;
	} else {
		if (!yiaddr && opt50 &&
		    at_nat_identity_valid(opt50, 0, 0,
					  c->phone_ip ? c->phone_ip : st->last_phone_ip,
					  c->phone_mask ? c->phone_mask : st->last_phone_mask))
			yiaddr = opt50;
		if (!yiaddr)
			return 0; /* no lease+1 invention (collision) */
		if (!at_nat_identity_valid(yiaddr, 0, 0,
					   c->phone_ip ? c->phone_ip : st->last_phone_ip,
					   c->phone_mask ? c->phone_mask : st->last_phone_mask) &&
		    !(c->title_ip && yiaddr == c->title_ip))
			return 0;
		if (!gw)
			gw = (yiaddr & 0xffffff00u) | 1u;
		if (!dns) dns = gw;
	}
	opts[olen++] = 53; opts[olen++] = 1; opts[olen++] = msgtype;
	opts[olen++] = 54; opts[olen++] = 4; put_be32(opts + olen, gw); olen += 4;
	if (!nak) {
		opts[olen++] = 51; opts[olen++] = 4; put_be32(opts + olen, 3600); olen += 4;
		opts[olen++] = 58; opts[olen++] = 4; put_be32(opts + olen, 1800); olen += 4;
		opts[olen++] = 59; opts[olen++] = 4; put_be32(opts + olen, 3150); olen += 4;
		opts[olen++] = 1;  opts[olen++] = 4; put_be32(opts + olen, mask); olen += 4;
		opts[olen++] = 28; opts[olen++] = 4;
		put_be32(opts + olen, (yiaddr ? yiaddr : c->title_ip) | ~mask); olen += 4;
		opts[olen++] = 3;  opts[olen++] = 4; put_be32(opts + olen, gw); olen += 4;
		opts[olen++] = 6;  opts[olen++] = 4; put_be32(opts + olen, dns); olen += 4;
	}
	opts[olen++] = 255;
	bootp_len = 240 + olen;
	frame_len = 14 + 20 + 8 + bootp_len;
	if (frame_len < 300)
		frame_len = 300;
	if (!buf || cap < frame_len)
		return 0;
	memset(buf, 0, frame_len);
	memcpy(buf, c->title_mac, 6);
	memcpy(buf + 6, c->own_mac, 6);
	put_be16(buf + 12, 0x0800);
	{
		uint8_t *ip = buf + 14;
		uint8_t *udp = ip + 20;
		uint8_t *b = udp + 8;
		ip[0] = 0x45;
		put_be16(ip + 2, (uint16_t)(20 + 8 + bootp_len));
		put_be16(ip + 4, (uint16_t)(xid & 0xffff));
		ip[8] = 64;
		ip[9] = 17;
		put_be32(ip + 12, gw);
		put_be32(ip + 16, 0xffffffffu);
		ip_checksum_fix(ip, 20);
		put_be16(udp, 67);
		put_be16(udp + 2, 68);
		put_be16(udp + 4, (uint16_t)(8 + bootp_len));
		b[0] = 2; b[1] = 1; b[2] = 6;
		put_be32(b + 4, xid);
		put_be16(b + 10, be16(d + 10));
		put_be32(b + 12, ciaddr); /* copy ciaddr */
		put_be32(b + 16, yiaddr);
		put_be32(b + 20, gw);
		memcpy(b + 28, d + 28, 16);
		put_be32(b + 236, 0x63825363u);
		memcpy(b + 240, opts, olen);
		l4_checksum_fix(ip, 20, 20 + 8 + bootp_len);
	}
	return frame_len;
}

static uint32_t build_dhcp_answer(AtNatState *st, const uint8_t *req,
				  uint32_t req_len, uint8_t *buf,
				  uint32_t cap)
{
	return build_dhcp_answer_ex(st, req, req_len, buf, cap, false);
}
static uint32_t build_arp_proxy(AtNatState *st, const uint8_t *req,
				uint8_t *buf, uint32_t cap)
{
	AtNatConfig *c = &st->cfg;
	if (!buf || cap < 60)
		return 0;
	memset(buf, 0, 60); /* pad runt */
	memcpy(buf, c->title_mac, 6);
	memcpy(buf + 6, c->own_mac, 6);
	put_be16(buf + 12, 0x0806);
	put_be16(buf + 14, 1);
	put_be16(buf + 16, 0x0800);
	buf[18] = 6;
	buf[19] = 4;
	put_be16(buf + 20, 2); /* reply */
	memcpy(buf + 22, c->own_mac, 6);
	put_be32(buf + 28, be32(req + 38)); /* target IP asked */
	memcpy(buf + 32, c->title_mac, 6);
	put_be32(buf + 38, be32(req + 28)); /* sender IP */
	return 60;
}

uint32_t at_nat_outbound(AtNatState *st, uint8_t *frame, uint32_t len,
			 bool wired_down, uint32_t now_ms,
			 uint8_t *reply_buf, uint32_t reply_cap,
			 uint32_t *reply_len)
{
	AtNatConfig *c = &st->cfg;
	AtFrameInfo fi;
	uint32_t ihl, total;
	*reply_len = 0;
	gate_expire(st, now_ms);
	st->pending_tcp53 = st->pending_l2_da = st->pending_arp_da = false;
	st->tx_seen++;
	if (!at_frame_classify(frame, len, &fi)) {
		st->tx_drop_malformed++;
		return AT_NAT_TX_DROP;
	}
	learn(st, &fi, frame, now_ms);
	if (fi.is_bcast || fi.is_mcast)
		st->tx_bcast_mcast++;
	if (fi.is_arp) {
		st->tx_arp++;
		if (len < 42 || frame[18] != 6 || frame[19] != 4)
			return AT_NAT_TX_LOCAL_ONLY;
		/* ARP proxy only configured gw/dns (not unconditional
		 * .1 once gw observed non-.1). Assumed .1 still proxied. */
		if (fi.arp_opcode == 1 && c->title_ip &&
		    fi.arp_sender_ip == c->title_ip &&
		    memcmp(frame + 6, c->title_mac, 6) == 0 &&
		    fi.arp_target_ip &&
		    (fi.arp_target_ip == c->title_gw ||
		     fi.arp_target_ip == c->title_dns)) {
			/* v7.3 R0 gate: first who-has-gw stays local
			 * (router answers, cache stays correct).
			 * Repeat opens only on a >=500 ms span
			 * inside a 5 min window (burst count alone
			 * never opens; >30 s backoff still does).
			 * wired_down answers but never latches;
			 * dhcp-gate/title-phone bypass does not
			 * latch arp gate or count as arp repeat. */
			if (!st->arp_gw_count ||
			    age_gt(now_ms, st->arp_gw_last_ms,
				   AT_NAT_REPEAT_WINDOW_MS)) {
				st->arp_gw_first_ms = now_ms;
				st->arp_gw_count = 1;
			} else
				st->arp_gw_count++;
			st->arp_gw_last_ms = now_ms;
			{
				bool repeat = st->arp_gw_count >= 2 &&
					(int32_t)(now_ms -
						st->arp_gw_first_ms) >=
						(int32_t)AT_NAT_REPEAT_SPAN_MS;
				if (!wired_down && !repeat &&
				    !at_nat_gate_fresh(st, now_ms) &&
				    !at_nat_title_phone_fresh(st, now_ms) &&
				    !(tentative_fresh(st, now_ms) && !st->bypass_blocked)) {
					st->tx_arp_proxy_suppressed++;
					return AT_NAT_TX_LOCAL_ONLY;
				}
				if (repeat) {
					if (!st->arp_gate_open)
						st->tx_gate_repeat_arp++;
					st->arp_gate_open = true;
					st->arp_gate_last_ms = now_ms;
					st->bypass_blocked = false;
				}
			}
			if (c->title_gw_assumed)
				st->tx_arp_proxy_assumed_gw++;
			uint32_t n = build_arp_proxy(st, frame, reply_buf,
						     reply_cap);
			if (n) {
				*reply_len = n;
				st->tx_arp_proxy++;
				return AT_NAT_TX_REPLY_TO_TITLE;
			}
		}
		/* Replug evidence: title ARPing a LAN peer (not
		 * gw/dns, not phone subnet) is back on LAN identity;
		 * close gate/title-phone so no proxy/bridge race. */
		if (c->title_ip && fi.arp_sender_ip == c->title_ip &&
		    memcmp(frame + 6, c->title_mac, 6) == 0 &&
		    fi.arp_target_ip &&
		    fi.arp_target_ip != c->title_gw &&
		    fi.arp_target_ip != c->title_dns &&
		    (fi.arp_target_ip &
		     (c->title_mask ? c->title_mask : 0xffffff00u)) ==
			    (c->title_ip &
			     (c->title_mask ? c->title_mask : 0xffffff00u)) &&
		    !ip_in_phone_subnet(c, fi.arp_target_ip))
			lan_success(st, now_ms);
		/* Bridge ARP: title on phone subnet. own_mac identity:
		 * SA and payload sender MAC both own_mac so phone
		 * caches title_phone_ip -> own_mac. Only opcode 1/2,
		 * sender == title_phone_ip/tentative, target in phone
		 * subnet, SA title_mac. */
		if (c->phone_ip && c->gw_mac_known && fi.arp_sender_ip &&
		    c->phone_mask && !st->subnet_overlap &&
		    (fi.arp_opcode == 1 || fi.arp_opcode == 2) &&
		    memcmp(frame + 6, c->title_mac, 6) == 0 &&
		    (fi.arp_sender_ip & c->phone_mask) ==
			    (c->phone_ip & c->phone_mask) &&
		    fi.arp_sender_ip != c->phone_ip &&
		    (!c->title_phone_ip ||
		     fi.arp_sender_ip == c->title_phone_ip ||
		     fi.arp_sender_ip == st->dhcp_tentative_ip) &&
		    fi.arp_target_ip &&
		    (fi.arp_target_ip & c->phone_mask) ==
			    (c->phone_ip & c->phone_mask)) {
			memcpy(frame + 6, c->own_mac, 6);
			memcpy(frame + 22, c->own_mac, 6); /* payload sender */
			/* R10 DA: request broadcast, reply to
			 * payload target MAC (or phone gw). */
			{
				uint8_t want[6];
				if (fi.arp_opcode == 1)
					memset(want, 0xff, 6);
				else if (!(frame[32] & 1u) &&
					 (frame[32] || frame[33] || frame[34]))
					memcpy(want, frame + 32, 6);
				else
					memcpy(want, c->gw_mac, 6);
				if (memcmp(frame, want, 6) != 0) {
					memcpy(frame, want, 6);
					st->tx_arp_da_rewritten++;
					st->pending_arp_da = true;
				}
			}
			st->tx_arp_forwarded++;
			return AT_NAT_TX_FORWARD;
		}
		/* v8.2 counter only (see nat.h): ARP to a LAN
		 * peer stays local by design. */
		if (c->title_ip && fi.arp_sender_ip == c->title_ip &&
		    fi.arp_target_ip &&
		    fi.arp_target_ip != c->title_ip &&
		    fi.arp_target_ip != c->title_gw &&
		    fi.arp_target_ip != c->title_dns &&
		    (fi.arp_target_ip &
		     (c->title_mask ? c->title_mask : 0xffffff00u)) ==
			    (c->title_ip &
			     (c->title_mask ? c->title_mask :
					      0xffffff00u)))
			st->tx_arp_lan_local++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	if (fi.ethertype != 0x0800) {
		st->tx_non_ip++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	if (!ip_header(frame, len, &ihl, &total)) {
		st->tx_drop_malformed++;
		return AT_NAT_TX_DROP;
	}
	if (fi.is_dhcp) {
		st->tx_dhcp++;
		bool chaddr_title =
			memcmp(fi.dhcp_chaddr, c->title_mac, 6) == 0;
		bool phone_ready = c->phone_ip && c->gw_mac_known;
		bool src_phone = c->phone_mask && fi.src_ip &&
			(fi.src_ip & c->phone_mask) ==
				(c->phone_ip & c->phone_mask);
		bool opt50_phone = c->phone_mask && fi.dhcp_opt50 &&
			(fi.dhcp_opt50 & c->phone_mask) ==
				(c->phone_ip & c->phone_mask);
		bool selects_phone = fi.dhcp_opt54 && c->phone_gw &&
			fi.dhcp_opt54 == c->phone_gw;
		/* Title acceptance of the tentative lease: a
		 * REQUEST (title chaddr, client port, full BOOTP)
		 * selecting exactly the tentative yiaddr promotes
		 * it to title_phone_ip. This is the promotion the
		 * repeated-OFFER path used to fake: the title
		 * demonstrably received and chose the offer.
		 * Never while bypass is blocked (LAN won). */
		if (fi.dhcp_msgtype == 3 && chaddr_title &&
		    fi.src_port == 68 && total >= ihl + 8 + 240 &&
		    fi.dhcp_opt50 && fi.dhcp_opt50 == st->dhcp_tentative_ip &&
		    tentative_fresh(st, now_ms) && !st->bypass_blocked) {
			c->title_phone_ip = fi.dhcp_opt50;
			st->title_phone_ms = now_ms;
			st->dhcp_tentative_ip = 0;
			st->rx_dhcp_tentative_promoted++;
		}
		if (fi.src_port != 68 || !chaddr_title ||
		    total < ihl + 8 + 240) {
			st->tx_dhcp_starved++;
			return AT_NAT_TX_LOCAL_ONLY;
		}
		/* DECLINE/RELEASE: forward if title_phone lease held,
		 * clear it; never answer locally. */
		if (fi.dhcp_msgtype == 4 || fi.dhcp_msgtype == 7) {
			bool had = c->title_phone_ip || st->dhcp_tentative_ip;
			c->title_phone_ip = 0; st->title_phone_ms = 0;
			st->dhcp_tentative_ip = 0;
			if (had && phone_ready) {
				uint8_t *d = frame + 14 + ihl + 8;
				memcpy(frame + 6, c->own_mac, 6);
				memset(frame, 0xff, 6);
				put_be16(d + 10,
					 (uint16_t)(be16(d + 10) | 0x8000u));
				put_be32(d + 24, 0); /* giaddr */
				d[3] = 0; /* hops */
				st->dhcp_xid_outstanding = fi.dhcp_xid;
				st->dhcp_xid_ms = now_ms;
				l4_checksum_fix(frame + 14, ihl, total);
				st->tx_dhcp_forwarded++;
				st->tx_dhcp_bridge++;
				st->tx_decline_release_fwd++;
				return AT_NAT_TX_FORWARD;
			}
			return AT_NAT_TX_LOCAL_ONLY;
		}
		/* INFORM: never forward (phone ignores); local answer */
		if (fi.dhcp_msgtype == 8) {
			uint32_t n = build_dhcp_answer_ex(st, frame, len,
						       reply_buf, reply_cap,
						       src_phone);
			if (n) {
				*reply_len = n;
				st->tx_dhcp_answered++;
				st->tx_dhcp_identity++;
				return AT_NAT_TX_REPLY_TO_TITLE;
			}
			return AT_NAT_TX_LOCAL_ONLY;
		}
		if (fi.dhcp_msgtype != 1 && fi.dhcp_msgtype != 3)
			return AT_NAT_TX_LOCAL_ONLY;
		/* Bridge decision v7.1:
		 * DISCOVER src 0 (clean boot / re-DHCP) always bridges
		 *   when phone ready, even if identity file exists.
		 * REQUEST selecting phone (opt54/opt50/src phone)
		 *   always bridges, never identity-starved.
		 * No title identity: bridge.
		 * Proven LAN renew (src/ciaddr == title_ip, or opt54
		 *   == title_gw) with identity: identity answer.
		 * DISCOVER with LAN src: identity (hot-pull renew-ish). */
		bool proven_lan_renew =
			c->title_ip &&
			(fi.src_ip == c->title_ip ||
			 fi.dhcp_ciaddr == c->title_ip ||
			 (fi.dhcp_msgtype == 3 && fi.dhcp_opt50 &&
			  fi.dhcp_opt50 == c->title_ip &&
			  !selects_phone && !opt50_phone) ||
			 (fi.dhcp_opt54 && c->title_gw &&
			  fi.dhcp_opt54 == c->title_gw &&
			  fi.dhcp_msgtype == 3));
		/* v7.3 R0 repeat evidence: 2nd src-0 DISCOVER with
		 * a >=500 ms span inside a 5 min window (router
		 * would have answered; DHCP backoff >30 s still
		 * bridges, a 30 ms burst never does) opens the
		 * gate; first stays local Ethernet-in. */
		bool discover_repeat = false;
		if (fi.dhcp_msgtype == 1 && fi.src_ip == 0) {
			if (!st->dhcp_discover_count ||
			    age_gt(now_ms, st->dhcp_discover_last_ms,
				   AT_NAT_REPEAT_WINDOW_MS)) {
				st->dhcp_discover_first_ms = now_ms;
				st->dhcp_discover_count = 1;
			} else
				st->dhcp_discover_count++;
			st->dhcp_discover_last_ms = now_ms;
			discover_repeat = st->dhcp_discover_count >= 2 &&
				(int32_t)(now_ms -
					st->dhcp_discover_first_ms) >=
					(int32_t)AT_NAT_REPEAT_SPAN_MS;
			if (discover_repeat) {
				if (!st->dhcp_gate_open)
					st->tx_gate_repeat_bridge++;
				st->dhcp_gate_open = true;
				st->dhcp_gate_last_ms = now_ms;
				st->bypass_blocked = false;
				st->dhcp_suppressed_len = 0;
			}
		}
		/* LAN-identity success closes gate/bypasses and
		 * cancels any single-send fallback (router won). */
		if (proven_lan_renew && !selects_phone &&
		    !opt50_phone && !src_phone)
			lan_success(st, now_ms);
		bool bridge = false;
		if (phone_ready && !st->subnet_overlap) {
			if (fi.dhcp_msgtype == 1 && fi.src_ip == 0)
				bridge = true;
			else if (selects_phone || opt50_phone || src_phone)
				bridge = true;
			else if (!c->title_ip)
				bridge = true;
			else if (fi.dhcp_msgtype == 1 && !proven_lan_renew &&
				 fi.src_ip == 0)
				bridge = true;
		}
		if (bridge && proven_lan_renew && !selects_phone &&
		    !opt50_phone && !src_phone)
			bridge = false; /* R3 identity, not bridge */
		if (bridge && !wired_down &&
		    !at_nat_gate_fresh(st, now_ms) &&
		    !at_nat_title_phone_fresh(st, now_ms) &&
		    !tentative_fresh(st, now_ms) &&
		    !selects_phone && !opt50_phone && !src_phone) {
			/* R0: Ethernet-in first DISCOVER/REQUEST:
			 * LAN router wins, no phone race. Repeat
			 * span, wired_down, fresh phone lease, or
			 * explicit phone selection opens. Store the
			 * frame for the single-send fallback poll;
			 * suppressed here, starved only at fallback
			 * timeout (distinct counters, F6). */
			st->tx_bridge_suppressed++;
			if (len <= sizeof st->dhcp_suppressed_frame) {
				memcpy(st->dhcp_suppressed_frame, frame, len);
				st->dhcp_suppressed_len = len;
				st->dhcp_suppressed_ms = now_ms;
			}
			return AT_NAT_TX_LOCAL_ONLY;
		}
		if (bridge) {
			uint8_t *d = frame + 14 + ihl + 8;
			if (selects_phone || opt50_phone || src_phone) {
				/* Title chose the phone server: gate
				 * opens (TTL-bounded), but this is
				 * not repeat evidence. */
				st->dhcp_gate_open = true;
				st->dhcp_gate_last_ms = now_ms;
				st->bypass_blocked = false;
			}
			st->dhcp_suppressed_len = 0;
			memcpy(frame + 6, c->own_mac, 6);
			memset(frame, 0xff, 6);
			/* BROADCAST flag so OFFER/ACK broadcast */
			put_be16(d + 10, (uint16_t)(be16(d + 10) | 0x8000u));
			put_be32(d + 24, 0); /* giaddr zero */
			d[3] = 0; /* hops zero */
			st->dhcp_xid_outstanding = fi.dhcp_xid;
			st->dhcp_xid_ms = now_ms;
			/* fix UDP csum if present */
			l4_checksum_fix(frame + 14, ihl, total);
			st->tx_dhcp_forwarded++;
			st->tx_dhcp_bridge++;
			return AT_NAT_TX_FORWARD;
		}
		/* Identity answer only proven LAN renew / LAN DISCOVER
		 * with known identity. Clean-boot DISCOVER when phone
		 * not ready: identity fallback if identity exists
		 * (keeps config), counted starved-bridge. */
		if (c->title_ip &&
		    (proven_lan_renew || fi.src_ip == c->title_ip ||
		     fi.dhcp_msgtype == 1)) {
			uint32_t n = build_dhcp_answer(st, frame, len,
						       reply_buf, reply_cap);
			if (n) {
				*reply_len = n;
				st->tx_dhcp_answered++;
				st->tx_dhcp_identity++;
				if (!phone_ready && fi.src_ip == 0)
					st->tx_dhcp_starved++;
				return AT_NAT_TX_REPLY_TO_TITLE;
			}
		}
		st->tx_dhcp_starved++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	if (fi.is_dns)
		st->tx_dns++;
	else if (fi.ip_proto == 6)
		st->tx_tcp++;
	else if (fi.ip_proto == 17)
		st->tx_udp++;
	else if (fi.ip_proto == 1)
		st->tx_icmp++;
	else
		st->tx_other_ip++;
	if (fi.is_bcast || fi.is_mcast || fi.dst_ip == 0xffffffffu ||
	    (fi.dst_ip >> 24) == 127 || (fi.dst_ip >> 28) == 0xEu ||
	    fi.dst_ip == 0) {
		st->tx_drop_bcast++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	/* LAN destination check BEFORE L2 (overlap leak fix).
	 * DNS redirect exception handled in NAT path; in overlap
	 * mode LAN dst (incl DNS to LAN gw?) stays local except
	 * DNS redirect still allowed via NAT below when dst is
	 * title gw/dns and overlap? Safer: overlap -> DNS to
	 * gw/dns redirected via NAT, other LAN local. */
	{
		uint32_t mask = c->title_mask ? c->title_mask : 0xffffff00u;
		bool lan_dst = c->title_ip &&
			(fi.dst_ip & mask) == (c->title_ip & mask);
		bool dns_redir_candidate = fi.is_dns && fi.dst_port == 53 &&
			fi.src_ip == c->title_ip;
		/* R6 TCP/53 to LAN resolver: NAT-forward when
		 * Ethernet-out evidence (wired_down/gate/phone
		 * lease); Ethernet-in stays local (router DNS
		 * works, no duplicate). UDP redirect unchanged. */
		bool tcp53_nat = fi.ip_proto == 6 && fi.dst_port == 53 &&
			fi.src_ip == c->title_ip &&
			(wired_down || at_nat_gate_fresh(st, now_ms) ||
			 at_nat_title_phone_fresh(st, now_ms));
		if (fi.ip_proto == 6 && fi.dst_port == 53)
			dns_redir_candidate = tcp53_nat;
		if (lan_dst && fi.src_ip == c->title_ip &&
		    !dns_redir_candidate) {
			st->tx_lan_local++;
			/* LAN peer traffic = replug/LAN identity:
			 * close gate + phone bypasses (F1). DNS to
			 * router is excluded (redirect candidate),
			 * so Ethernet-out DNS never closes it. */
			if (!ip_in_phone_subnet(c, fi.dst_ip))
				lan_success(st, now_ms);
			if (st->subnet_overlap)
				st->tx_overlap_local++;
			return AT_NAT_TX_LOCAL_ONLY;
		}
		if (lan_dst && fi.src_ip != c->title_ip &&
		    c->phone_mask && fi.src_ip &&
		    (fi.src_ip & c->phone_mask) == (c->phone_ip & c->phone_mask)) {
			/* phone-subnet src to LAN dst in overlap: local */
			st->tx_lan_local++;
			st->tx_overlap_local++;
			return AT_NAT_TX_LOCAL_ONLY;
		}
	}
	/* L4 minimum lengths / port 0 / AH drop */
	{
		uint16_t frag0 = be16(frame + 20);
		bool frag = (frag0 & 0x3fffu) != 0;
		if (!frag) {
			if (fi.ip_proto == 6 &&
			    (total < ihl + 20 || fi.src_port == 0 ||
			     fi.dst_port == 0)) {
				st->tx_drop_malformed++;
				return AT_NAT_TX_DROP;
			}
			if (fi.ip_proto == 17) {
				uint16_t ul = total >= ihl + 8 ?
					be16(frame + 14 + ihl + 4) : 0;
				if (total < ihl + 8 || fi.src_port == 0 ||
				    fi.dst_port == 0 || ul < 8 ||
				    ul > total - ihl) {
					st->tx_drop_malformed++;
					return AT_NAT_TX_DROP;
				}
			}
			if (fi.ip_proto == 51) { /* AH cannot NAT */
				st->tx_drop_malformed++;
				return AT_NAT_TX_DROP;
			}
		}
	}
	/* Title on phone subnet: L2, strict src/SA, MSS clamp,
	 * fragment-safe checksum. */
	if (c->phone_mask && fi.src_ip && fi.src_ip != c->phone_ip &&
	    (fi.src_ip & c->phone_mask) == (c->phone_ip & c->phone_mask) &&
	    !st->subnet_overlap) {
		if (memcmp(frame + 6, c->title_mac, 6) != 0 ||
		    (c->title_phone_ip &&
		     fi.src_ip != c->title_phone_ip &&
		     fi.src_ip != st->dhcp_tentative_ip)) {
			st->tx_drop_other_src++;
			st->learn_reject++;
			return AT_NAT_TX_LOCAL_ONLY;
		}
		if (!c->title_phone_ip)
			c->title_phone_ip = fi.src_ip;
		st->title_phone_ms = now_ms;
		st->title_phone_out_ms = now_ms;
		st->bypass_blocked = false;
		if (!c->gw_mac_known || !c->phone_ip) {
			st->tx_drop_no_phone++;
			return AT_NAT_TX_DROP;
		}
		/* LAN dst already returned local above */
		memcpy(frame + 6, c->own_mac, 6);
		/* R10: DA always phone gw MAC (off-subnet and
		 * phone-subnet unicast; stale own/router DA
		 * would be dropped by phone stack). */
		if (memcmp(frame, c->gw_mac, 6) != 0) {
			memcpy(frame, c->gw_mac, 6);
			st->tx_l2_da_rewritten++;
			st->pending_l2_da = true;
		}
		{
			uint16_t frag = be16(frame + 20);
			if ((frag & 0x3fffu) == 0) {
				if (fi.ip_proto == 6)
					clamp_mss(frame, ihl, total, st);
				l4_checksum_fix(frame + 14, ihl, total);
				if (fi.ip_proto == 1) {
					icmp_checksum_fix(frame + 14, ihl, total);
					st->tx_icmp_csum_fixed++;
				}
			} else {
				st->tx_frag_forwarded++;
				/* P2 first-fragment MSS clamp with
				 * incremental L4 csum adjust. */
				if (!(frag & 0x1fffu) && fi.ip_proto == 6 &&
				    total >= ihl + 20) {
					uint16_t ov = 0, nv = 0;
					clamp_mss_ex(frame, ihl, total, st,
						     &ov, &nv);
					if (ov && total >= ihl + 18) {
						uint8_t *l4 = frame + 14 + ihl;
						uint32_t sum = (uint16_t)~be16(l4 + 16);
						sum += (uint16_t)~ov;
						sum += nv;
						while (sum >> 16)
							sum = (sum & 0xffffu) + (sum >> 16);
						put_be16(l4 + 16,
							 (uint16_t)~sum ?
							 (uint16_t)~sum : 0xffffu);
					}
				}
				ip_checksum_fix(frame + 14, ihl);
			}
		}
		st->tx_nat_forwarded++;
		return AT_NAT_TX_FORWARD;
	}
	if (!c->title_ip) {
		st->tx_drop_no_title_ip++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	if (fi.src_ip != c->title_ip) {
		st->tx_drop_other_src++;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	{
		uint32_t mask = c->title_mask ? c->title_mask : 0xffffff00u;
		bool lan = (fi.dst_ip & mask) == (c->title_ip & mask);
		bool dns_redirect = fi.is_dns && fi.dst_port == 53 &&
				    fi.ip_proto == 17 &&
				    fi.dst_ip != c->phone_gw &&
				    fi.dst_ip != c->phone_dns &&
				    (fi.dst_ip >> 24) != 127;
		bool tcp53_redirect = fi.ip_proto == 6 &&
			fi.dst_port == 53 && lan &&
			(wired_down || at_nat_gate_fresh(st, now_ms) ||
			 at_nat_title_phone_fresh(st, now_ms));
		if (lan && !dns_redirect && !tcp53_redirect) {
			st->tx_lan_local++;
			if (!ip_in_phone_subnet(c, fi.dst_ip))
				lan_success(st, now_ms);
			return AT_NAT_TX_LOCAL_ONLY;
		}
		if (!c->phone_ip || !c->phone_gw || !c->gw_mac_known) {
			st->tx_drop_no_phone++;
			return AT_NAT_TX_DROP;
		}
		{
			uint16_t frag = be16(frame + 20);
			if (frag & 0x1fffu) {
				uint32_t i2;
				uint16_t frag_id = be16(frame + 18);
				AtNatMapping *fm = NULL;
				for (i2 = 0; i2 < AT_NAT_MAPPINGS; i2++) {
					AtNatMapping *cand = &st->map[i2];
					if (cand->used &&
					    cand->proto == fi.ip_proto &&
					    cand->remote_ip == fi.dst_ip &&
					    cand->ip_id == frag_id) {
						fm = cand;
						break;
					}
				}
				if (!fm) {
					st->tx_drop_fragment++;
					return AT_NAT_TX_DROP;
				}
				fm->last_ms = now_ms;
				fm->packets_out++;
				memcpy(frame, c->gw_mac, 6);
				memcpy(frame + 6, c->own_mac, 6);
				put_be32(frame + 14 + 12, c->phone_ip);
				put_be32(frame + 14 + 16, fm->wire_remote_ip);
				ip_checksum_fix(frame + 14, ihl);
				st->tx_frag_forwarded++;
				st->tx_nat_forwarded++;
				return AT_NAT_TX_FORWARD;
			}
		}
		{
			uint8_t *ip = frame + 14;
			uint32_t wire_dst = fi.dst_ip;
			uint16_t local_port = 0, remote_port = 0;
			AtNatMapping *m;
			bool first_frag = (be16(frame + 20) & 0x2000u) != 0;
			if (dns_redirect || tcp53_redirect)
				wire_dst = c->phone_dns ? c->phone_dns
							: c->phone_gw;
			if (tcp53_redirect) {
				st->tx_tcp53_nat++;
				st->pending_tcp53 = true;
			}
			if (fi.ip_proto == 6 || fi.ip_proto == 17) {
				local_port = fi.src_port;
				remote_port = fi.dst_port;
			} else if (fi.ip_proto == 1) {
				if (total < ihl + 8) {
					st->tx_drop_malformed++;
					return AT_NAT_TX_DROP;
				}
				local_port = be16(frame + 14 + ihl + 4);
				remote_port = 0;
			} else if (fi.ip_proto == 0 || fi.ip_proto == 255) {
				st->tx_drop_malformed++;
				return AT_NAT_TX_DROP;
			} else {
				local_port = 0;
				remote_port = 0;
				st->tx_generic_proto++;
			}
			m = map_find(st, fi.ip_proto, local_port,
				     fi.dst_ip, remote_port);
			if (m && m->wire_remote_ip != wire_dst) {
				/* wire_remote change: re-check clash,
				 * remap wire port if needed */
				m->wire_remote_ip = wire_dst;
				m->wire_local_port = 0;
			}
			if (!m)
				m = map_create(st, fi.ip_proto, local_port,
					       fi.dst_ip, wire_dst,
					       remote_port, now_ms);
			if (!m)
				return AT_NAT_TX_DROP;
			/* R1: reassign whenever wire port is 0
			 * (wire_remote change), regardless of
			 * packets_out; never emit port 0. */
			if (!m->wire_local_port &&
			    (fi.ip_proto == 6 || fi.ip_proto == 17 ||
			     fi.ip_proto == 1)) {
				uint16_t wp = local_port ? local_port : 40000u;
				uint32_t tries;
				bool assigned = false;
				for (tries = 0; tries < 4096; tries++) {
					bool clash = false;
					uint32_t j;
					for (j = 0; j < AT_NAT_MAPPINGS; j++) {
						AtNatMapping *o = &st->map[j];
						if (o != m && o->used &&
						    o->proto == fi.ip_proto &&
						    o->wire_local_port == wp &&
						    o->wire_remote_ip == wire_dst &&
						    o->remote_port == remote_port) {
							clash = true;
							break;
						}
					}
					if (!clash) { assigned = true; break; }
					wp = (uint16_t)(wp + 1u);
					if (wp < 1024u)
						wp = 40000u;
				}
				if (!assigned) {
					st->tx_map_full++;
					return AT_NAT_TX_DROP;
				}
				m->wire_local_port = wp;
				if (wp != local_port)
					st->tx_port_remapped++;
			}
			m->last_ms = now_ms;
			m->packets_out++;
			/* fragment ip_id: only first fragment sets it,
			 * non-fragment packets don't orphan trains */
			if (first_frag)
				m->ip_id = be16(frame + 18);
			if (dns_redirect)
				st->tx_dns_redirected++;
			uint16_t mss_old = 0, mss_new = 0;
			if (fi.ip_proto == 6)
				clamp_mss_ex(frame, ihl, total, st,
					     &mss_old, &mss_new);
			if (m->wire_local_port != local_port &&
			    (fi.ip_proto == 6 || fi.ip_proto == 17) &&
			    total >= ihl + 2)
				put_be16(frame + 14 + ihl,
					 m->wire_local_port);
			if (m->wire_local_port != local_port &&
			    fi.ip_proto == 1 && total >= ihl + 6)
				put_be16(frame + 14 + ihl + 4,
					 m->wire_local_port);
			memcpy(frame, c->gw_mac, 6);
			memcpy(frame + 6, c->own_mac, 6);
			put_be32(ip + 12, c->phone_ip);
			put_be32(ip + 16, wire_dst);
			ip_checksum_fix(ip, ihl);
			if (first_frag) {
				/* L4 csum covers whole datagram; do not
				 * recompute over fragment. Port remap
				 * above would invalidate it: if remapped,
				 * incremental adjust is complex; instead
				 * restore original port for fragmented
				 * flows (clash risk counted, csum valid
				 * after src/dst rewrite? src/dst also
				 * in pseudo-header...). Honest approach:
				 * fragmented NAT with address rewrite
				 * needs incremental csum. Do RFC1624
				 * incremental update for src/dst/port. */
				if (fi.ip_proto == 6 || fi.ip_proto == 17) {
					uint32_t coff = fi.ip_proto == 6 ? 16 : 6;
					if (total >= ihl + coff + 2) {
						uint8_t *l4 = ip + ihl;
						uint16_t old_c = be16(l4 + coff);
						if (old_c || fi.ip_proto == 6) {
							uint32_t sum = (uint16_t)~old_c;
							/* subtract old pseudo src/dst/port, add new */
							sum += (uint16_t)~(uint16_t)(fi.src_ip >> 16);
							sum += (uint16_t)~(uint16_t)fi.src_ip;
							sum += (uint16_t)~(uint16_t)(fi.dst_ip >> 16);
							sum += (uint16_t)~(uint16_t)fi.dst_ip;
							sum += (uint16_t)(c->phone_ip >> 16);
							sum += (uint16_t)c->phone_ip;
							sum += (uint16_t)(wire_dst >> 16);
							sum += (uint16_t)wire_dst;
							if (m->wire_local_port != local_port) {
								sum += (uint16_t)~local_port;
								sum += m->wire_local_port;
							}
							if (mss_old) {
								sum += (uint16_t)~mss_old;
								sum += mss_new;
							}
							while (sum >> 16)
								sum = (sum & 0xffffu) + (sum >> 16);
							{
								uint16_t nc = (uint16_t)~sum;
								put_be16(l4 + coff, nc ? nc : 0xffffu);
							}
						}
					}
				}
				st->tx_frag_forwarded++;
			} else {
				l4_checksum_fix(ip, ihl, total);
				if (fi.ip_proto == 1) {
					icmp_checksum_fix(ip, ihl, total);
					st->tx_icmp_csum_fixed++;
				}
			}
			st->tx_nat_forwarded++;
			return AT_NAT_TX_FORWARD;
		}
	}
}

uint32_t at_nat_poll(AtNatState *st, uint32_t now_ms, bool wired_down,
		     uint8_t *reply_buf, uint32_t reply_cap,
		     uint32_t *reply_len)
{
	AtNatConfig *c = &st->cfg;
	uint8_t frame[512];
	uint32_t len;
	*reply_len = 0;
	gate_expire(st, now_ms);
	if (!st->dhcp_suppressed_len)
		return AT_NAT_TX_LOCAL_ONLY;
	if (at_nat_gate_fresh(st, now_ms) ||
	    at_nat_title_phone_fresh(st, now_ms)) {
		st->dhcp_suppressed_len = 0;
		return AT_NAT_TX_LOCAL_ONLY;
	}
	if ((int32_t)(now_ms - st->dhcp_suppressed_ms) <
	    (int32_t)AT_NAT_SINGLE_FALLBACK_MS)
		return AT_NAT_TX_LOCAL_ONLY;
	len = st->dhcp_suppressed_len;
	memcpy(frame, st->dhcp_suppressed_frame, len);
	st->dhcp_suppressed_len = 0;
	/* No repeat and no LAN answer in 8 s: this DISCOVER was
	 * starved by suppression (distinct from suppressed). */
	st->tx_dhcp_starved++;
	(void)wired_down;
	if (c->title_ip && !st->subnet_overlap) {
		uint32_t n = build_dhcp_answer(st, frame, len,
					       reply_buf, reply_cap);
		if (n) {
			*reply_len = n;
			st->tx_dhcp_answered++;
			st->tx_dhcp_identity++;
			st->tx_dhcp_fallback_identity++;
			return AT_NAT_TX_REPLY_TO_TITLE;
		}
	}
	if (c->phone_ip && c->gw_mac_known && !st->subnet_overlap &&
	    reply_cap >= len) {
		AtFrameInfo fi;
		uint32_t ihl, total;
		if (!at_frame_classify(frame, len, &fi) ||
		    !ip_header(frame, len, &ihl, &total))
			return AT_NAT_TX_LOCAL_ONLY;
		memcpy(reply_buf, frame, len);
		{
			uint8_t *d = reply_buf + 14 + ihl + 8;
			memcpy(reply_buf + 6, c->own_mac, 6);
			memset(reply_buf, 0xff, 6);
			put_be16(d + 10,
				 (uint16_t)(be16(d + 10) | 0x8000u));
			put_be32(d + 24, 0);
			d[3] = 0;
			st->dhcp_xid_outstanding = fi.dhcp_xid;
			st->dhcp_xid_ms = now_ms;
			l4_checksum_fix(reply_buf + 14, ihl, total);
		}
		*reply_len = len;
		st->tx_dhcp_forwarded++;
		st->tx_dhcp_bridge++;
		st->tx_dhcp_fallback_bridge++;
		st->dhcp_gate_open = true;
		st->dhcp_gate_last_ms = now_ms;
		st->bypass_blocked = false;
		return AT_NAT_TX_FORWARD;
	}
	return AT_NAT_TX_LOCAL_ONLY;
}

uint32_t at_nat_inbound(AtNatState *st, uint8_t *frame, uint32_t len,
			uint32_t now_ms)
{
	AtNatConfig *c = &st->cfg;
	AtFrameInfo fi;
	uint32_t ihl, total, i;
	gate_expire(st, now_ms);
	st->rx_seen++;
	if (!at_frame_classify(frame, len, &fi)) {
		st->rx_drop_malformed++;
		return AT_NAT_RX_DROP;
	}
	if (fi.is_arp) {
		st->rx_arp++;
		if (len < 42 || frame[18] != 6 || frame[19] != 4) {
			st->rx_arp_reject++;
			return AT_NAT_RX_DROP;
		}
		/* gw MAC learn only sender==phone_gw, SA==payload mac */
		if (fi.arp_opcode == 2 && c->phone_gw &&
		    fi.arp_sender_ip == c->phone_gw &&
		    memcmp(frame + 6, fi.arp_sender_mac, 6) == 0) {
			memcpy(c->gw_mac, frame + 22, 6);
			if (!c->gw_mac_known)
				st->rx_arp_gw_learned++;
			c->gw_mac_known = true;
		}
		/* Answer who-has title_phone_ip locally (own_mac
		 * identity). Build reply in place, padded by caller
		 * buffer (frame copy is NS_FRAME_MAX / test buf). */
		if (fi.arp_opcode == 1 && c->title_phone_ip &&
		    fi.arp_target_ip == c->title_phone_ip &&
		    fi.arp_sender_ip && c->phone_mask &&
		    (fi.arp_sender_ip & c->phone_mask) ==
			    (c->phone_ip & c->phone_mask)) {
			/* R2 rate limit: max 4 answers / 1 s */
			if (!st->rx_arp_answer_window_ms ||
			    (int32_t)(now_ms - st->rx_arp_answer_window_ms) >= 1000) {
				st->rx_arp_answer_window_ms = now_ms ? now_ms : 1;
				st->rx_arp_answer_window_count = 0;
			}
			if (++st->rx_arp_answer_window_count > 4) {
				st->rx_arp_answer_rate_limited++;
				return AT_NAT_RX_DROP;
			}
			/* Transform request into reply to sender.
			 * NOTE: this returns DELIVER with a frame
			 * addressed to phone sender MAC; shell must
			 * TX it to phone, not deliver to title.
			 * Signal via DA != title_mac: shell checks.
			 * For host API compat, we instead build reply
			 * and mark rx_arp_req_answered; shell sends. */
			uint8_t sender_mac[6];
			uint32_t sender_ip = fi.arp_sender_ip;
			memcpy(sender_mac, fi.arp_sender_mac, 6);
			memcpy(frame, sender_mac, 6);
			memcpy(frame + 6, c->own_mac, 6);
			put_be16(frame + 20, 2);
			memcpy(frame + 22, c->own_mac, 6);
			put_be32(frame + 28, c->title_phone_ip);
			memcpy(frame + 32, sender_mac, 6);
			put_be32(frame + 38, sender_ip);
			st->rx_arp_req_answered++;
			/* Special: DA is phone-side; caller TXes.
			 * Return DELIVER; shell distinguishes by DA. */
			return AT_NAT_RX_DELIVER;
		}
		/* ARP reply for title phone IP: sender must be phone_gw
		 * (or phone-subnet peer with SA==payload), target mac
		 * own/title. Rewrite DA title, SA gw_mac/own. */
		if (fi.arp_opcode == 2 && c->title_phone_ip &&
		    fi.arp_target_ip == c->title_phone_ip) {
			if (fi.arp_sender_ip != c->phone_gw &&
			    !(c->phone_mask &&
			      (fi.arp_sender_ip & c->phone_mask) ==
				      (c->phone_ip & c->phone_mask))) {
				st->rx_arp_reject++;
				return AT_NAT_RX_DROP;
			}
			if (memcmp(frame + 6, fi.arp_sender_mac, 6) != 0) {
				st->rx_arp_reject++;
				return AT_NAT_RX_DROP;
			}
			memcpy(frame, c->title_mac, 6);
			/* payload target MAC -> title so title accepts */
			memcpy(frame + 32, c->title_mac, 6);
			st->rx_arp_delivered++;
			return AT_NAT_RX_DELIVER;
		}
		if (fi.arp_opcode == 1 && c->title_phone_ip &&
		    fi.arp_target_ip == c->title_phone_ip)
			st->rx_arp_reject++;
		return AT_NAT_RX_DROP;
	}
	if (fi.is_dhcp) {
		st->rx_dhcp++;
		/* Authenticated inbound DHCP only */
		uint32_t ihl2, total2;
		if (!ip_header(frame, len, &ihl2, &total2) ||
		    total2 < ihl2 + 8 + 240 ||
		    fi.src_port != 67 || fi.dst_port != 68 ||
		    fi.dhcp_op != 2 ||
		    memcmp(fi.dhcp_chaddr, c->title_mac, 6) != 0 ||
		    (fi.dhcp_msgtype != 2 && fi.dhcp_msgtype != 5 &&
		     fi.dhcp_msgtype != 6)) {
			if (memcmp(fi.dhcp_chaddr, c->title_mac, 6) == 0)
				st->rx_dhcp_reject++;
			return AT_NAT_RX_DROP;
		}
		/* server identity: src or opt54 == phone_gw (allow
		 * phone_dns as server), xid outstanding if tracked */
		uint32_t siaddr = be32(frame + 14 + ihl2 + 8 + 20);
		bool src_phone_subnet = c->phone_mask && fi.src_ip &&
			(fi.src_ip & c->phone_mask) ==
				(c->phone_ip & c->phone_mask);
		/* P2 variants: src 0 / other phone-subnet server
		 * with opt54 or siaddr == phone_gw. Public src
		 * never authenticates. */
		bool server_ok = (c->phone_gw && fi.src_ip == c->phone_gw) ||
			(c->phone_gw && fi.dhcp_opt54 == c->phone_gw &&
			 (fi.src_ip == 0 || src_phone_subnet)) ||
			(c->phone_gw && siaddr == c->phone_gw &&
			 (fi.src_ip == 0 || src_phone_subnet)) ||
			(c->phone_dns && fi.src_ip == c->phone_dns);
		if (!server_ok) {
			st->rx_dhcp_reject++;
			return AT_NAT_RX_DROP;
		}
		if (st->dhcp_xid_outstanding && st->dhcp_xid_ms &&
		    (int32_t)(now_ms - st->dhcp_xid_ms) > 30000) {
			st->dhcp_xid_outstanding = 0; /* P2 expiry */
			st->rx_dhcp_xid_expired++;
		}
		if (st->dhcp_xid_outstanding &&
		    fi.dhcp_xid != st->dhcp_xid_outstanding) {
			st->rx_dhcp_reject++;
			return AT_NAT_RX_DROP;
		}
		{
			uint32_t yi = be32(frame + 14 + ihl2 + 8 + 16);
			if (fi.dhcp_msgtype == 6) { /* NAK */
				st->dhcp_tentative_ip = 0;
				st->dhcp_xid_outstanding = 0;
				/* clear title_phone only if it was tentative;
				 * NAK never credits verified (no rx_nat++) */
				memcpy(frame, c->title_mac, 6);
				st->rx_dhcp_delivered++;
				return AT_NAT_RX_DELIVER;
			}
			/* OFFER/ACK yiaddr validation */
			if (!yi || yi == c->phone_ip || yi == c->phone_gw ||
			    !c->phone_mask ||
			    (yi & c->phone_mask) != (c->phone_ip & c->phone_mask) ||
			    !ip_host_ok(yi, c->phone_mask)) {
				st->rx_dhcp_reject++;
				if (yi && yi == c->phone_ip)
					st->dhcp_collapse++;
				return AT_NAT_RX_DROP;
			}
			if (fi.dhcp_msgtype == 2) {
				/* OFFER only refreshes the tentative
				 * lease, however often it repeats (P1):
				 * an undelivered/unaccepted OFFER is not
				 * the title's address, and promoting it
				 * to title_phone_ip fabricated release/
				 * Flow-B evidence (title_phone_fresh)
				 * for a lease XNet never accepted.
				 * Promotion requires title acceptance:
				 * ACK (below), a REQUEST selecting this
				 * yiaddr (outbound path), or the title
				 * sourcing ARP/data from it (learn()).
				 * Tentative still opens the bridge/ARP
				 * gates while fresh, so the exchange
				 * can complete once a user registers. */
				st->dhcp_tentative_ip = yi;
				st->dhcp_tentative_ms = now_ms;
				/* No bypass_blocked clear on OFFER:
				 * LAN-won stays won until title
				 * acceptance (REQUEST/ACK) or gate
				 * repeat evidence. */
			} else { /* ACK */
				c->title_phone_ip = yi;
				st->title_phone_ms = now_ms;
				st->bypass_blocked = false;
				st->dhcp_tentative_ip = 0;
				st->dhcp_xid_outstanding = 0;
			}
			memcpy(frame, c->title_mac, 6);
			st->rx_dhcp_delivered++;
			/* OFFER/NAK do NOT credit verified: only ACK
			 * counts toward rx_nat_delivered */
			if (fi.dhcp_msgtype == 5)
				st->rx_nat_delivered++;
			return AT_NAT_RX_DELIVER;
		}
	}
	if (fi.ethertype != 0x0800 || !ip_header(frame, len, &ihl, &total)) {
		st->rx_drop_malformed++;
		return AT_NAT_RX_DROP;
	}
	/* Inbound fragments to title_phone_ip: deliver L2 (title
	 * reassembles), counted. To phone_ip: mapping/ip_id below. */
	if (fi.dst_ip != c->phone_ip) {
		if (c->title_phone_ip && c->phone_ip &&
		    c->title_phone_ip != c->phone_ip &&
		    fi.dst_ip == c->title_phone_ip) {
			uint16_t frag = be16(frame + 20);
			/* MSS clamp SYN-ACK on L2 path */
			if ((frag & 0x3fffu) == 0 && fi.ip_proto == 6) {
				clamp_mss(frame, ihl, total, st);
				l4_checksum_fix(frame + 14, ihl, total);
			}
			if (frag & 0x3fffu)
				st->rx_frag_delivered++;
			/* P2 first-frag MSS clamp L2 */
			if ((frag & 0x2000u) && !(frag & 0x1fffu) &&
			    fi.ip_proto == 6 && total >= ihl + 20) {
				uint16_t ov = 0, nv = 0;
				clamp_mss_ex(frame, ihl, total, st, &ov, &nv);
				if (ov && total >= ihl + 18) {
					uint8_t *l4 = frame + 14 + ihl;
					uint32_t sum = (uint16_t)~be16(l4 + 16);
					sum += (uint16_t)~ov; sum += nv;
					while (sum >> 16)
						sum = (sum & 0xffffu) + (sum >> 16);
					put_be16(l4 + 16, (uint16_t)~sum ?
						 (uint16_t)~sum : 0xffffu);
				}
			}
			memcpy(frame, c->title_mac, 6);
			if (!c->gw_mac_known)
				memcpy(frame + 6, c->own_mac, 6);
			st->rx_nat_delivered++;
			/* F7: unsolicited L2 to title_phone is
			 * delivered but earns no verified/extension
			 * credit alone; credit needs recent L2
			 * outbound from the title. */
			if (st->title_phone_out_ms &&
			    !age_gt(now_ms, st->title_phone_out_ms,
				    AT_NAT_L2_CREDIT_WINDOW_MS))
				st->rx_data_delivered++;
			return AT_NAT_RX_DELIVER;
		}
		st->rx_not_for_us++;
		return AT_NAT_RX_DROP;
	}
	if (!c->phone_ip || fi.dst_ip == 0) {
		st->rx_not_for_us++;
		return AT_NAT_RX_DROP;
	}
	/* ICMP error */
	if (fi.ip_proto == 1 && total >= ihl + 8 + 20) {
		uint8_t *icmp = frame + 14 + ihl;
		if (icmp[0] == 3 || icmp[0] == 11 || icmp[0] == 12) {
			uint8_t *emb = icmp + 8;
			uint32_t eihl = (uint32_t)(emb[0] & 0x0f) * 4u;
			/* require eihl+8 for ICMP-embedded (id at +4..5),
			 * eihl+4 otherwise; check bounds vs total */
			if ((emb[0] >> 4) == 4 && eihl >= 20 &&
			    total >= ihl + 8 + eihl + 4) {
				uint8_t eproto = emb[9];
				uint16_t elocal = 0, eremote = 0;
				bool have_ports = total >= ihl + 8 + eihl + 4;
				if (eproto == 1) {
					if (total < ihl + 8 + eihl + 8)
						have_ports = false;
					else {
						elocal = be16(emb + eihl + 4);
						eremote = 0;
					}
				} else if (eproto == 6 || eproto == 17) {
					elocal = be16(emb + eihl);
					eremote = be16(emb + eihl + 2);
				} else {
					have_ports = false;
				}
				if (have_ports) {
					uint32_t emb_src = be32(emb + 12);
					uint32_t emb_dst = be32(emb + 16);
					for (i = 0; i < AT_NAT_MAPPINGS; i++) {
						AtNatMapping *cand = &st->map[i];
						uint16_t wire = cand->wire_local_port ?
							cand->wire_local_port : cand->local_port;
						if (cand->used &&
						    cand->proto == eproto &&
						    wire == elocal &&
						    cand->remote_port == eremote &&
						    emb_src == c->phone_ip &&
						    (emb_dst == cand->wire_remote_ip ||
						     emb_dst == cand->remote_ip)) {
							uint8_t *ip = frame + 14;
							cand->last_ms = now_ms;
							cand->packets_in++;
							memcpy(frame, c->title_mac, 6);
							if (c->title_gw_mac_known)
								memcpy(frame + 6, c->title_gw_mac, 6);
							else
								memcpy(frame + 6, c->own_mac, 6);
							put_be32(ip + 16, c->title_ip);
							put_be32(emb + 12, c->title_ip);
							put_be32(emb + 16, cand->remote_ip);
							/* embedded L4 port back to local */
							if (eproto == 6 || eproto == 17)
								put_be16(emb + eihl, cand->local_port);
							if (eproto == 1)
								put_be16(emb + eihl + 4, cand->local_port);
							ip_checksum_fix(emb, eihl);
							ip_checksum_fix(ip, ihl);
							icmp_checksum_fix(ip, ihl, total);
							st->rx_icmp_error_delivered++;
							st->rx_nat_delivered++;
							/* F7: delivered via a
						 * mapping = solicited
						 * data credit. */
							st->rx_data_delivered++;
							return AT_NAT_RX_DELIVER;
						}
					}
				}
			}
			st->rx_no_mapping++;
			return AT_NAT_RX_DROP;
		}
	}
	{
		uint16_t local_port = 0, remote_port = 0;
		AtNatMapping *m = NULL;
		uint16_t frag = be16(frame + 20);
		bool is_frag = (frag & 0x3fffu) != 0;
		bool first_frag = (frag & 0x2000u) && !(frag & 0x1fffu);
		if (fi.ip_proto == 6 || fi.ip_proto == 17) {
			if (!is_frag || first_frag) {
				/* short L4: drop, never write past end */
				if (fi.ip_proto == 6 && total < ihl + 20) {
					st->rx_drop_malformed++;
					return AT_NAT_RX_DROP;
				}
				if (fi.ip_proto == 17 && total < ihl + 8) {
					st->rx_drop_malformed++;
					return AT_NAT_RX_DROP;
				}
			}
			local_port = fi.dst_port;
			remote_port = fi.src_port;
		} else if (fi.ip_proto == 1) {
			if (total < ihl + 8) {
				st->rx_drop_malformed++;
				return AT_NAT_RX_DROP;
			}
			local_port = be16(frame + 14 + ihl + 4);
		} else {
			local_port = 0;
			remote_port = 0;
		}
		if (is_frag && !first_frag) {
			/* non-first fragment: match by proto/src/ip_id */
			uint16_t frag_id = be16(frame + 18);
			for (i = 0; i < AT_NAT_MAPPINGS; i++) {
				AtNatMapping *cand = &st->map[i];
				if (cand->used && cand->proto == fi.ip_proto &&
				    cand->wire_remote_ip == fi.src_ip &&
				    cand->ip_id && cand->ip_id == frag_id) {
					m = cand;
					break;
				}
			}
			if (!m) {
				st->rx_drop_fragment++;
				return AT_NAT_RX_DROP;
			}
			m->last_ms = now_ms;
			m->packets_in++;
			memcpy(frame, c->title_mac, 6);
			if (c->title_gw_mac_known)
				memcpy(frame + 6, c->title_gw_mac, 6);
			else
				memcpy(frame + 6, c->own_mac, 6);
			put_be32(frame + 14 + 12, m->remote_ip);
			put_be32(frame + 14 + 16, c->title_ip);
			ip_checksum_fix(frame + 14, ihl);
			st->rx_frag_delivered++;
			st->rx_nat_delivered++;
			st->rx_data_delivered++;
			return AT_NAT_RX_DELIVER;
		}
		/* Last-flow cache, validated like map_find's (full
		 * key + not expired); a stale entry only costs the
		 * scan below. */
		{
			AtNatMapping *cand = &st->map[st->map_cache_in &
						      (AT_NAT_MAPPINGS - 1u)];
			uint16_t cand_wire = cand->wire_local_port ?
				cand->wire_local_port : cand->local_port;
			uint32_t timeout = cand->proto == 6 ? 3600000u :
				cand->proto == 17 ? 300000u : 60000u;
			if (cand->used && cand->proto == fi.ip_proto &&
			    cand_wire == local_port &&
			    cand->wire_remote_ip == fi.src_ip &&
			    cand->remote_port == remote_port &&
			    (int32_t)(now_ms - cand->last_ms) <=
				    (int32_t)timeout)
				m = cand;
		}
		for (i = 0; !m && i < AT_NAT_MAPPINGS; i++) {
			AtNatMapping *cand = &st->map[i];
			uint16_t cand_wire = cand->wire_local_port ?
				cand->wire_local_port : cand->local_port;
			if (cand->used && cand->proto == fi.ip_proto &&
			    cand_wire == local_port &&
			    cand->wire_remote_ip == fi.src_ip &&
			    cand->remote_port == remote_port) {
				/* expiry check inbound (caller-independent);
				 * only a key match pays for it now */
				uint32_t timeout = cand->proto == 6 ?
					3600000u : cand->proto == 17 ?
					300000u : 60000u;
				if ((int32_t)(now_ms - cand->last_ms) >
					    (int32_t)timeout)
					continue;
				m = cand;
				st->map_cache_in = (uint16_t)i;
				break;
			}
		}
		if (!m) {
			/* No title_phone==phone_ip unmapped deliver */
			st->rx_no_mapping++;
			return AT_NAT_RX_DROP;
		}
		m->last_ms = now_ms;
		m->packets_in++;
		if (first_frag)
			m->ip_id = be16(frame + 18);
		{
			uint8_t *ip = frame + 14;
			memcpy(frame, c->title_mac, 6);
			if (c->title_gw_mac_known)
				memcpy(frame + 6, c->title_gw_mac, 6);
			else
				memcpy(frame + 6, c->own_mac, 6); /* DNS SA restored */
			put_be32(ip + 12, m->remote_ip);
			put_be32(ip + 16, c->title_ip);
			if ((fi.ip_proto == 6 || fi.ip_proto == 17) &&
			    total >= ihl + 4)
				put_be16(frame + 14 + ihl + 2, m->local_port);
			if (fi.ip_proto == 1 && total >= ihl + 6)
				put_be16(frame + 14 + ihl + 4, m->local_port);
			ip_checksum_fix(ip, ihl);
			if (first_frag) {
				uint16_t mss_old = 0, mss_new = 0;
				if (fi.ip_proto == 6 && total >= ihl + 20)
					clamp_mss_ex(frame, ihl, total, st,
						     &mss_old, &mss_new);
				/* incremental L4 csum for src/dst/port */
				if (fi.ip_proto == 6 || fi.ip_proto == 17) {
					uint32_t coff = fi.ip_proto == 6 ? 16 : 6;
					if (total >= ihl + coff + 2) {
						uint8_t *l4 = ip + ihl;
						uint16_t old_c = be16(l4 + coff);
						if (old_c || fi.ip_proto == 6) {
							uint16_t wire = m->wire_local_port ?
								m->wire_local_port : m->local_port;
							uint32_t sum = (uint16_t)~old_c;
							sum += (uint16_t)~(uint16_t)(fi.src_ip >> 16);
							sum += (uint16_t)~(uint16_t)fi.src_ip;
							sum += (uint16_t)~(uint16_t)(fi.dst_ip >> 16);
							sum += (uint16_t)~(uint16_t)fi.dst_ip;
							sum += (uint16_t)(m->remote_ip >> 16);
							sum += (uint16_t)m->remote_ip;
							sum += (uint16_t)(c->title_ip >> 16);
							sum += (uint16_t)c->title_ip;
							if (wire != m->local_port) {
								sum += (uint16_t)~wire;
								sum += m->local_port;
							}
							if (mss_old) {
								sum += (uint16_t)~mss_old;
								sum += mss_new;
							}
							while (sum >> 16)
								sum = (sum & 0xffffu) + (sum >> 16);
							{
								uint16_t nc = (uint16_t)~sum;
								put_be16(l4 + coff, nc ? nc : 0xffffu);
							}
						}
					}
				}
				st->rx_frag_delivered++;
			} else {
				if (fi.ip_proto == 6)
					clamp_mss(frame, ihl, total, st); /* SYN-ACK */
				l4_checksum_fix(ip, ihl, total);
				if (fi.ip_proto == 1)
					icmp_checksum_fix(ip, ihl, total);
			}
		}
		st->rx_nat_delivered++;
		st->rx_data_delivered++;
		return AT_NAT_RX_DELIVER;
	}
}
