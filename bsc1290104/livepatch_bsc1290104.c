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


/* klp-ccp: from net/ipv4/inet_hashtables.c */
#include <linux/module.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/vmalloc.h>

#include <net/addrconf.h>
#include <net/inet_connection_sock.h>
#include <net/inet_hashtables.h>

/* klp-ccp: from include/net/inet_hashtables.h */
struct sock *klpp___inet_lookup_established(struct net *net,
				       struct inet_hashinfo *hashinfo,
				       const __be32 saddr, const __be16 sport,
				       const __be32 daddr, const u16 hnum,
				       const int dif);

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

static u32 (*klpe_inet_ehashfn)(const struct net *net, const __be32 laddr,
			const __u16 lport, const __be32 faddr,
			const __be16 fport);

void sock_gen_put(struct sock *sk);

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL(sym, sec)					\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL KLPR____EXPORT_SYMBOL

#define KLPR_EXPORT_SYMBOL_GPL(sym)					\
	KLPR___EXPORT_SYMBOL(sym, "_gpl")

/* klp-ccp: from net/ipv4/inet_hashtables.c */
KLPR_EXPORT_SYMBOL_GPL(sock_gen_put)

static inline int hlist_nulls_unhashed_lockless(const struct hlist_nulls_node *h)
{
        return !READ_ONCE(h->pprev);
}

struct sock *klpp___inet_lookup_established(struct net *net,
				  struct inet_hashinfo *hashinfo,
				  const __be32 saddr, const __be16 sport,
				  const __be32 daddr, const u16 hnum,
				  const int dif)
{
	INET_ADDR_COOKIE(acookie, saddr, daddr);
	const __portpair ports = INET_COMBINED_PORTS(sport, hnum);
	struct sock *sk;
	const struct hlist_nulls_node *node;
	/* Optimize here for direct hit, only listening connections can
	 * have wildcards anyways.
	 */
	unsigned int hash = (*klpe_inet_ehashfn)(net, daddr, hnum, saddr, sport);
	unsigned int slot = hash & hashinfo->ehash_mask;
	struct inet_ehash_bucket *head = &hashinfo->ehash[slot];

begin:
	sk_nulls_for_each_rcu(sk, node, &head->chain) {
		if (unlikely(!node))
			goto begin;
		if (sk->sk_hash != hash)
			continue;
		if (likely(INET_MATCH(sk, net, acookie,
				      saddr, daddr, ports, dif))) {
			if (unlikely(!atomic_inc_not_zero(&sk->sk_refcnt)))
				goto out;
			if (unlikely(hlist_nulls_unhashed_lockless(&sk->sk_nulls_node) ||
				     !INET_MATCH(sk, net, acookie, saddr, daddr, ports,
						 dif))) {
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


#include <linux/kernel.h>
#include "../kallsyms_relocs.h"

static struct klp_kallsyms_reloc klp_funcs[] = {
	{ "inet_ehashfn", (void *)&klpe_inet_ehashfn },
};

int livepatch_bsc1290104_init(void)
{
	return __klp_resolve_kallsyms_relocs(klp_funcs, ARRAY_SIZE(klp_funcs));
}

