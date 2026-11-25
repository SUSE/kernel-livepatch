/*
 * bsc1290104_net_ipv4_inet_hashtables
 *
 * Fix for CVE-2026-99288, bsc#1290104
 *
 *  Copyright (c) 2026 SUSE
 *  Author: Vincenzo Mezzela <vincenzo.mezzela@suse.com>
 *
 *  Based on the original Linux kernel code. Other copyrights apply.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */


#include "livepatch_bsc1290104.h"


/* klp-ccp: from net/ipv4/inet_hashtables.c */
#include <linux/module.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/vmalloc.h>
#include <linux/memblock.h>

#include <net/addrconf.h>
#include <net/inet_connection_sock.h>
#include <net/inet_hashtables.h>

/* klp-ccp: from include/net/inet_hashtables.h */
struct sock *klpp___inet_lookup_established(struct net *net,
				       struct inet_hashinfo *hashinfo,
				       const __be32 saddr, const __be16 sport,
				       const __be32 daddr, const u16 hnum,
				       const int dif, const int sdif);

/* klp-ccp: from net/ipv4/inet_hashtables.c */
#if IS_ENABLED(CONFIG_IPV6)
#include <net/inet6_hashtables.h>
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif
#include <net/secure_seq.h>
#include <net/ip.h>
#include <net/tcp.h>
#include <net/sock_reuseport.h>

u32 inet_ehashfn(const struct net *net, const __be32 laddr,
		 const __u16 lport, const __be32 faddr,
		 const __be16 fport);

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL(sym, sec, ns)						\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL(sym, sec, ns)	KLPR____EXPORT_SYMBOL(sym, sec, ns)

#define KLPR__EXPORT_SYMBOL(sym, sec)	KLPR___EXPORT_SYMBOL(sym, sec, "")

#define KLPR_EXPORT_SYMBOL_GPL(sym)		KLPR__EXPORT_SYMBOL(sym, "_gpl")

/* klp-ccp: from net/ipv4/inet_hashtables.c */
KLPR_EXPORT_SYMBOL_GPL(inet_ehashfn)

void sock_gen_put(struct sock *sk);

KLPR_EXPORT_SYMBOL_GPL(sock_gen_put)

struct sock *klpp___inet_lookup_established(struct net *net,
				  struct inet_hashinfo *hashinfo,
				  const __be32 saddr, const __be16 sport,
				  const __be32 daddr, const u16 hnum,
				  const int dif, const int sdif)
{
	INET_ADDR_COOKIE(acookie, saddr, daddr);
	const __portpair ports = INET_COMBINED_PORTS(sport, hnum);
	struct sock *sk;
	const struct hlist_nulls_node *node;
	/* Optimize here for direct hit, only listening connections can
	 * have wildcards anyways.
	 */
	unsigned int hash = inet_ehashfn(net, daddr, hnum, saddr, sport);
	unsigned int slot = hash & hashinfo->ehash_mask;
	struct inet_ehash_bucket *head = &hashinfo->ehash[slot];

begin:
	sk_nulls_for_each_rcu(sk, node, &head->chain) {
		if (sk->sk_hash != hash)
			continue;
		if (likely(inet_match(net, sk, acookie, ports, dif, sdif))) {
			if (unlikely(!refcount_inc_not_zero(&sk->sk_refcnt)))
				goto out;
			if (unlikely(hlist_nulls_unhashed_lockless(&sk->sk_nulls_node) ||
				     !inet_match(net, sk, acookie, ports, dif,
						 sdif))) {
				sock_gen_put(sk);
				goto begin;
			}
			goto found;
		}
	}
	/*
	 * if the nulls value we got at the end of this lookup is
	 * not the expected one, we must restart lookup.
	 * We probably met an item that was moved to another chain.
	 */
	if (get_nulls_value(node) != slot)
		goto begin;
out:
	sk = NULL;
found:
	return sk;
}
KLPR_EXPORT_SYMBOL_GPL(klpp___inet_lookup_established)


