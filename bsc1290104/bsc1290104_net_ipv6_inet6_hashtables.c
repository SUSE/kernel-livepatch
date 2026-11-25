/*
 * livepatch_bsc1290104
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


/* klp-ccp: from net/ipv6/inet6_hashtables.c */
#include <linux/module.h>
#include <linux/random.h>

#include <net/addrconf.h>
#include <net/inet_connection_sock.h>
#include <net/inet_hashtables.h>
#include <net/inet6_hashtables.h>

/* klp-ccp: from include/net/inet6_hashtables.h */
#if IS_ENABLED(CONFIG_IPV6)

struct sock *klpp___inet6_lookup_established(struct net *net,
					struct inet_hashinfo *hashinfo,
					const struct in6_addr *saddr,
					const __be16 sport,
					const struct in6_addr *daddr,
					const u16 hnum, const int dif,
					const int sdif);

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif /* IS_ENABLED(CONFIG_IPV6) */

/* klp-ccp: from net/ipv6/inet6_hashtables.c */
#include <net/secure_seq.h>
#include <net/ip.h>
#include <net/sock_reuseport.h>

u32 inet6_ehashfn(const struct net *net,
		  const struct in6_addr *laddr, const u16 lport,
		  const struct in6_addr *faddr, const __be16 fport);

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL(sym, sec, ns)						\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL(sym, sec, ns)	KLPR____EXPORT_SYMBOL(sym, sec, ns)

#define KLPR__EXPORT_SYMBOL(sym, sec)	KLPR___EXPORT_SYMBOL(sym, sec, "")

#define KLPR_EXPORT_SYMBOL_GPL(sym)		KLPR__EXPORT_SYMBOL(sym, "_gpl")

/* klp-ccp: from net/ipv6/inet6_hashtables.c */
KLPR_EXPORT_SYMBOL_GPL(inet6_ehashfn)

struct sock *klpp___inet6_lookup_established(struct net *net,
					struct inet_hashinfo *hashinfo,
					   const struct in6_addr *saddr,
					   const __be16 sport,
					   const struct in6_addr *daddr,
					   const u16 hnum,
					   const int dif, const int sdif)
{
	struct sock *sk;
	const struct hlist_nulls_node *node;
	const __portpair ports = INET_COMBINED_PORTS(sport, hnum);
	/* Optimize here for direct hit, only listening connections can
	 * have wildcards anyways.
	 */
	unsigned int hash = inet6_ehashfn(net, daddr, hnum, saddr, sport);
	unsigned int slot = hash & hashinfo->ehash_mask;
	struct inet_ehash_bucket *head = &hashinfo->ehash[slot];
begin:
	sk_nulls_for_each_rcu(sk, node, &head->chain) {
		if (sk->sk_hash != hash)
			continue;
		if (!inet6_match(net, sk, saddr, daddr, ports, dif, sdif))
			continue;
		if (unlikely(!refcount_inc_not_zero(&sk->sk_refcnt)))
			goto out;

		if (unlikely(hlist_nulls_unhashed_lockless(&sk->sk_nulls_node) ||
			     !inet6_match(net, sk, saddr, daddr, ports, dif,
					  sdif))) {
			sock_gen_put(sk);
			goto begin;
		}
		goto found;
	}
	if (get_nulls_value(node) != slot)
		goto begin;
out:
	sk = NULL;
found:
	return sk;
}

/* klp-ccp: from include/linux/export.h */
#define KLPR_EXPORT_SYMBOL(sym)		KLPR__EXPORT_SYMBOL(sym, "")

/* klp-ccp: from net/ipv6/inet6_hashtables.c */
KLPR_EXPORT_SYMBOL(klpp___inet6_lookup_established)


