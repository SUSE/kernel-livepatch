/*
 * bsc1264611_net_ipv4_tcp_ipv4
 *
 * Fix for CVE-2026-43198, bsc#1264611
 *
 *  Copyright (c) 2026 SUSE
 *  Author: Fernando Gonzalez <fernando.gonzalez@suse.com>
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


#include "livepatch_bsc1264611.h"

#define klpr_static_branch_unlikely(key) static_key_enabled(key)


/* klp-ccp: from net/ipv4/tcp_ipv4.c */
#define pr_fmt(fmt) "TCP: " fmt

#include <linux/bottom_half.h>
#include <linux/types.h>
#include <linux/fcntl.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/cache.h>
#include <linux/jhash.h>
#include <linux/init.h>
#include <linux/times.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <net/net_namespace.h>
#include <net/icmp.h>
#include <net/inet_hashtables.h>
#include <net/tcp.h>

/* klp-ccp: from include/net/tcp.h */
struct sock *klpp_tcp_v4_syn_recv_sock(const struct sock *sk, struct sk_buff *skb,
					     struct request_sock *req,
					     struct dst_entry *dst,
					     struct request_sock *req_unhash,
					     bool *own_req,
					     void (*opt_child_init)(struct sock *newsk,
								    const struct sock *sk));
#ifdef CONFIG_TCP_MD5SIG

/* klp-ccp: from include/linux/jump_label.h */

/* klp-ccp: from include/net/tcp.h */
static inline struct tcp_md5sig_key *
klpr_tcp_md5_do_lookup(const struct sock *sk, int l3index,
		  const union tcp_md5_addr *addr, int family)
{
	if (! klpr_static_branch_unlikely(&tcp_md5_needed.key))
		return NULL;
	return __tcp_md5_do_lookup(sk, l3index, addr, family);
}

#else
#error "klp-ccp: non-taken branch"
#endif

/* klp-ccp: from net/ipv4/tcp_ipv4.c */
#include <net/transp_v6.h>
#include <net/ipv6.h>
#include <net/inet_common.h>
#include <net/timewait_sock.h>
#include <net/xfrm.h>
#include <net/secure_seq.h>
#include <net/busy_poll.h>
#include <linux/inet.h>
#include <linux/ipv6.h>
#include <linux/stddef.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/inetdevice.h>
#include <linux/btf_ids.h>
#include <crypto/hash.h>
#include <linux/scatterlist.h>
#include <trace/events/tcp.h>

#ifdef CONFIG_TCP_MD5SIG

/* klp-ccp: from include/linux/jump_label_ratelimit.h */
#define KLPR_DEFINE_STATIC_KEY_DEFERRED_FALSE(name, rl)			\
	struct static_key_false_deferred name

/* klp-ccp: from net/ipv4/tcp_ipv4.c */
extern  KLPR_DEFINE_STATIC_KEY_DEFERRED_FALSE(tcp_md5_needed, HZ);

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL0(sym, sec, ns)						\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL0(sym, sec, ns)	KLPR____EXPORT_SYMBOL0(sym, sec, ns)

#define KLPR__EXPORT_SYMBOL0(sym, sec)	KLPR___EXPORT_SYMBOL0(sym, sec, "")

#define KLPR_EXPORT_SYMBOL0(sym)		KLPR__EXPORT_SYMBOL0(sym, "")

/* klp-ccp: from net/ipv4/tcp_ipv4.c */
KLPR_EXPORT_SYMBOL0(tcp_md5_needed)

struct tcp_md5sig_key *__tcp_md5_do_lookup(const struct sock *sk, int l3index,
					   const union tcp_md5_addr *addr,
					   int family);

KLPR_EXPORT_SYMBOL0(__tcp_md5_do_lookup)

int tcp_md5_key_copy(struct sock *sk, const union tcp_md5_addr *addr,
		     int family, u8 prefixlen, int l3index,
		     struct tcp_md5sig_key *key);

KLPR_EXPORT_SYMBOL0(tcp_md5_key_copy)

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif

struct sock *klpp_tcp_v4_syn_recv_sock(const struct sock *sk, struct sk_buff *skb,
					     struct request_sock *req,
					     struct dst_entry *dst,
					     struct request_sock *req_unhash,
					     bool *own_req,
					     void (*opt_child_init)(struct sock *newsk,
								    const struct sock *sk))
{
	struct inet_request_sock *ireq;
	bool found_dup_sk = false;
	struct inet_sock *newinet;
	struct tcp_sock *newtp;
	struct sock *newsk;
#ifdef CONFIG_TCP_MD5SIG
	const union tcp_md5_addr *addr;
	struct tcp_md5sig_key *key;
	int l3index;
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif
	struct ip_options_rcu *inet_opt;

	if (sk_acceptq_is_full(sk))
		goto exit_overflow;

	newsk = tcp_create_openreq_child(sk, req, skb);
	if (!newsk)
		goto exit_nonewsk;

	newsk->sk_gso_type = SKB_GSO_TCPV4;
	inet_sk_rx_dst_set(newsk, skb);

	newtp		      = tcp_sk(newsk);
	newinet		      = inet_sk(newsk);
	ireq		      = inet_rsk(req);
	sk_daddr_set(newsk, ireq->ir_rmt_addr);
	sk_rcv_saddr_set(newsk, ireq->ir_loc_addr);
	newsk->sk_bound_dev_if = ireq->ir_iif;
	newinet->inet_saddr   = ireq->ir_loc_addr;
	inet_opt	      = rcu_dereference(ireq->ireq_opt);
	RCU_INIT_POINTER(newinet->inet_opt, inet_opt);
	newinet->mc_index     = inet_iif(skb);
	newinet->mc_ttl	      = ip_hdr(skb)->ttl;
	newinet->rcv_tos      = ip_hdr(skb)->tos;
	inet_csk(newsk)->icsk_ext_hdr_len = 0;
	if (inet_opt)
		inet_csk(newsk)->icsk_ext_hdr_len = inet_opt->opt.optlen;
	atomic_set(&newinet->inet_id, get_random_u16());

	/* Set ToS of the new socket based upon the value of incoming SYN.
	 * ECT bits are set later in tcp_init_transfer().
	 */
	if (READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_reflect_tos))
		newinet->tos = tcp_rsk(req)->syn_tos & ~INET_ECN_MASK;

	if (!dst) {
		dst = inet_csk_route_child_sock(sk, newsk, req);
		if (!dst)
			goto put_and_exit;
	} else {
		/* syncookie case : see end of cookie_v4_check() */
	}
	sk_setup_caps(newsk, dst);

#if IS_ENABLED(CONFIG_IPV6)
	if (opt_child_init)
		opt_child_init(newsk, sk);
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif
	tcp_ca_openreq_child(newsk, dst);

	tcp_sync_mss(newsk, dst_mtu(dst));
	newtp->advmss = tcp_mss_clamp(tcp_sk(sk), dst_metric_advmss(dst));

	tcp_initialize_rcv_mss(newsk);

#ifdef CONFIG_TCP_MD5SIG
	l3index = l3mdev_master_ifindex_by_index(sock_net(sk), ireq->ir_iif);
	/* Copy over the MD5 key from the original socket */
	addr = (union tcp_md5_addr *)&newinet->inet_daddr;
	key = klpr_tcp_md5_do_lookup(sk, l3index, addr, AF_INET);
	if (key) {
		if (tcp_md5_key_copy(newsk, addr, AF_INET, 32, l3index, key))
			goto put_and_exit;
		sk_gso_disable(newsk);
	}
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif

	if (__inet_inherit_port(sk, newsk) < 0)
		goto put_and_exit;
	*own_req = inet_ehash_nolisten(newsk, req_to_sk(req_unhash),
				       &found_dup_sk);
	if (likely(*own_req)) {
		tcp_move_syn(newtp, req);
		ireq->ireq_opt = NULL;
	} else {
		newinet->inet_opt = NULL;

		if (!req_unhash && found_dup_sk) {
			/* This code path should only be executed in the
			 * syncookie case only
			 */
			bh_unlock_sock(newsk);
			sock_put(newsk);
			newsk = NULL;
		}
	}
	return newsk;

exit_overflow:
	NET_INC_STATS(sock_net(sk), LINUX_MIB_LISTENOVERFLOWS);
exit_nonewsk:
	dst_release(dst);
exit:
	tcp_listendrop(sk);
	return NULL;
put_and_exit:
	newinet->inet_opt = NULL;
	inet_csk_prepare_forced_close(newsk);
	tcp_done(newsk);
	goto exit;
}

KLPR_EXPORT_SYMBOL0(klpp_tcp_v4_syn_recv_sock)

void inet_sk_rx_dst_set(struct sock *sk, const struct sk_buff *skb);

KLPR_EXPORT_SYMBOL0(inet_sk_rx_dst_set)
