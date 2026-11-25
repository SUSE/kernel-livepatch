/*
 * bsc1264611_net_ipv6_tcp_ipv6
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


/* klp-ccp: from net/ipv6/tcp_ipv6.c */
#include <linux/bottom_half.h>
#include <linux/module.h>
#include <linux/errno.h>
#include <linux/types.h>
#include <linux/socket.h>
#include <linux/sockios.h>
#include <linux/net.h>
#include <linux/jiffies.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netdevice.h>
#include <linux/init.h>
#include <linux/jhash.h>
#include <linux/ipsec.h>
#include <linux/times.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/ipv6.h>
#include <linux/icmpv6.h>
#include <linux/random.h>
#include <linux/indirect_call_wrapper.h>
#include <net/tcp.h>

extern struct sock *klpp_tcp_v4_syn_recv_sock(const struct sock *sk, struct sk_buff *skb,
					     struct request_sock *req,
					     struct dst_entry *dst,
					     struct request_sock *req_unhash,
					     bool *own_req,
					     void (*opt_child_init)(struct sock *newsk,
								    const struct sock *sk));


/* klp-ccp: from include/net/tcp.h */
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

/* klp-ccp: from net/ipv6/tcp_ipv6.c */
#include <net/ndisc.h>
#include <net/inet6_hashtables.h>
#include <net/inet6_connection_sock.h>
#include <net/ipv6.h>
#include <net/transp_v6.h>
#include <net/addrconf.h>
#include <net/ip6_route.h>
#include <net/ip6_checksum.h>
#include <net/inet_ecn.h>
#include <net/protocol.h>
#include <net/xfrm.h>
#include <net/snmp.h>
#include <net/dsfield.h>
#include <net/timewait_sock.h>
#include <net/inet_common.h>
#include <net/secure_seq.h>
#include <net/busy_poll.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <crypto/hash.h>
#include <linux/scatterlist.h>
#include <trace/events/tcp.h>

extern const struct inet_connection_sock_af_ops ipv6_mapped;

#ifdef CONFIG_TCP_MD5SIG

extern const struct tcp_sock_af_ops tcp_sock_ipv6_mapped_specific;
#else
#error "klp-ccp: non-taken branch"
#endif

#define tcp_inet6_sk(sk) (&container_of_const(tcp_sk(sk), \
					      struct tcp6_sock, tcp)->inet6)

extern void inet6_sk_rx_dst_set(struct sock *sk, const struct sk_buff *skb);

#ifdef CONFIG_TCP_MD5SIG
static struct tcp_md5sig_key *klpr_tcp_v6_md5_do_lookup(const struct sock *sk,
						   const struct in6_addr *addr,
						   int l3index)
{
	return klpr_tcp_md5_do_lookup(sk, l3index,
				 (union tcp_md5_addr *)addr, AF_INET6);
}

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif

extern void tcp_v6_restore_cb(struct sk_buff *skb);

static void tcp_v6_mapped_child_init(struct sock *newsk, const struct sock *sk)
{
	struct inet_sock *newinet = inet_sk(newsk);
	struct ipv6_pinfo *newnp;

	newinet->pinet6 = newnp = tcp_inet6_sk(newsk);

	memcpy(newnp, tcp_inet6_sk(sk), sizeof(struct ipv6_pinfo));

	newnp->saddr = newsk->sk_v6_rcv_saddr;

	inet_csk(newsk)->icsk_af_ops = &ipv6_mapped;
	if (sk_is_mptcp(newsk))
		mptcpv6_handle_mapped(newsk, true);
	newsk->sk_backlog_rcv = tcp_v4_do_rcv;
#ifdef CONFIG_TCP_MD5SIG
	tcp_sk(newsk)->af_specific = &tcp_sock_ipv6_mapped_specific;
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif

	newnp->ipv6_mc_list = NULL;
	newnp->ipv6_ac_list = NULL;
	newnp->ipv6_fl_list = NULL;
	newnp->pktoptions  = NULL;
	newnp->opt	   = NULL;

	/* tcp_v4_syn_recv_sock_bsc1264610() has initialized newinet->mc_{index,ttl} */
	newnp->mcast_oif   = newinet->mc_index;
	newnp->mcast_hops  = newinet->mc_ttl;

	newnp->rcv_flowinfo = 0;
	if (tcp_inet6_sk(sk)->repflow)
		newnp->flow_label = 0;
}

extern struct sock *klpp_tcp_v6_syn_recv_sock(const struct sock *sk, struct sk_buff *skb,
					 struct request_sock *req,
					 struct dst_entry *dst,
					 struct request_sock *req_unhash,
					 bool *own_req)
{
	struct inet_request_sock *ireq;
	struct ipv6_pinfo *newnp;
	const struct ipv6_pinfo *np = tcp_inet6_sk(sk);
	struct ipv6_txoptions *opt;
	struct inet_sock *newinet;
	bool found_dup_sk = false;
	struct tcp_sock *newtp;
	struct sock *newsk;
#ifdef CONFIG_TCP_MD5SIG
	struct tcp_md5sig_key *key;
	int l3index;
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif
	struct flowi6 fl6;

	if (skb->protocol == htons(ETH_P_IP))
		return klpp_tcp_v4_syn_recv_sock(sk, skb, req, dst,
						       req_unhash, own_req,
						       tcp_v6_mapped_child_init);
	ireq = inet_rsk(req);

	if (sk_acceptq_is_full(sk))
		goto out_overflow;

	if (!dst) {
		dst = inet6_csk_route_req(sk, &fl6, req, IPPROTO_TCP);
		if (!dst)
			goto out;
	}

	newsk = tcp_create_openreq_child(sk, req, skb);
	if (!newsk)
		goto out_nonewsk;

	/*
	 * No need to charge this sock to the relevant IPv6 refcnt debug socks
	 * count here, tcp_create_openreq_child now does this for us, see the
	 * comment in that function for the gory details. -acme
	 */

	newsk->sk_gso_type = SKB_GSO_TCPV6;
	inet6_sk_rx_dst_set(newsk, skb);

	inet_sk(newsk)->pinet6 = tcp_inet6_sk(newsk);

	newtp = tcp_sk(newsk);
	newinet = inet_sk(newsk);
	newnp = tcp_inet6_sk(newsk);

	memcpy(newnp, np, sizeof(struct ipv6_pinfo));

	ip6_dst_store(newsk, dst, NULL, NULL);

	newsk->sk_v6_daddr = ireq->ir_v6_rmt_addr;
	newnp->saddr = ireq->ir_v6_loc_addr;
	newsk->sk_v6_rcv_saddr = ireq->ir_v6_loc_addr;
	newsk->sk_bound_dev_if = ireq->ir_iif;

	/* Now IPv6 options...

	   First: no IPv4 options.
	 */
	newinet->inet_opt = NULL;
	newnp->ipv6_mc_list = NULL;
	newnp->ipv6_ac_list = NULL;
	newnp->ipv6_fl_list = NULL;

	/* Clone RX bits */
	newnp->rxopt.all = np->rxopt.all;

	newnp->pktoptions = NULL;
	newnp->opt	  = NULL;
	newnp->mcast_oif  = tcp_v6_iif(skb);
	newnp->mcast_hops = ipv6_hdr(skb)->hop_limit;
	newnp->rcv_flowinfo = ip6_flowinfo(ipv6_hdr(skb));
	if (np->repflow)
		newnp->flow_label = ip6_flowlabel(ipv6_hdr(skb));

	/* Set ToS of the new socket based upon the value of incoming SYN.
	 * ECT bits are set later in tcp_init_transfer().
	 */
	if (READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_reflect_tos))
		newnp->tclass = tcp_rsk(req)->syn_tos & ~INET_ECN_MASK;

	/* Clone native IPv6 options from listening socket (if any)

	   Yes, keeping reference count would be much more clever,
	   but we make one more one thing there: reattach optmem
	   to newsk.
	 */
	opt = ireq->ipv6_opt;
	if (!opt)
		opt = rcu_dereference(np->opt);
	if (opt) {
		opt = ipv6_dup_options(newsk, opt);
		RCU_INIT_POINTER(newnp->opt, opt);
	}
	inet_csk(newsk)->icsk_ext_hdr_len = 0;
	if (opt)
		inet_csk(newsk)->icsk_ext_hdr_len = opt->opt_nflen +
						    opt->opt_flen;

	tcp_ca_openreq_child(newsk, dst);

	tcp_sync_mss(newsk, dst_mtu(dst));
	newtp->advmss = tcp_mss_clamp(tcp_sk(sk), dst_metric_advmss(dst));

	tcp_initialize_rcv_mss(newsk);

	newinet->inet_daddr = newinet->inet_saddr = LOOPBACK4_IPV6;
	newinet->inet_rcv_saddr = LOOPBACK4_IPV6;

#ifdef CONFIG_TCP_MD5SIG
	l3index = l3mdev_master_ifindex_by_index(sock_net(sk), ireq->ir_iif);

	/* Copy over the MD5 key from the original socket */
	key = klpr_tcp_v6_md5_do_lookup(sk, &newsk->sk_v6_daddr, l3index);
	if (key) {
		const union tcp_md5_addr *addr;

		addr = (union tcp_md5_addr *)&newsk->sk_v6_daddr;
		if (tcp_md5_key_copy(newsk, addr, AF_INET6, 128, l3index, key)) {
			inet_csk_prepare_forced_close(newsk);
			tcp_done(newsk);
			goto out;
		}
	}
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif

	if (__inet_inherit_port(sk, newsk) < 0) {
		inet_csk_prepare_forced_close(newsk);
		tcp_done(newsk);
		goto out;
	}
	*own_req = inet_ehash_nolisten(newsk, req_to_sk(req_unhash),
				       &found_dup_sk);
	if (*own_req) {
		tcp_move_syn(newtp, req);

		/* Clone pktoptions received with SYN, if we own the req */
		if (ireq->pktopts) {
			newnp->pktoptions = skb_clone_and_charge_r(ireq->pktopts, newsk);
			consume_skb(ireq->pktopts);
			ireq->pktopts = NULL;
			if (newnp->pktoptions)
				tcp_v6_restore_cb(newnp->pktoptions);
		}
	} else {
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

out_overflow:
	__NET_INC_STATS(sock_net(sk), LINUX_MIB_LISTENOVERFLOWS);
out_nonewsk:
	dst_release(dst);
out:
	tcp_listendrop(sk);
	return NULL;
}

extern const struct inet_connection_sock_af_ops ipv6_mapped;

#ifdef CONFIG_TCP_MD5SIG
extern const struct tcp_sock_af_ops tcp_sock_ipv6_mapped_specific;
#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif


#include <linux/livepatch.h>

extern typeof(inet6_sk_rx_dst_set) inet6_sk_rx_dst_set
	 KLP_RELOC_SYMBOL(vmlinux, vmlinux, inet6_sk_rx_dst_set);
extern typeof(ipv6_mapped) ipv6_mapped
	 KLP_RELOC_SYMBOL(vmlinux, vmlinux, ipv6_mapped);
extern typeof(mptcpv6_handle_mapped) mptcpv6_handle_mapped
	 KLP_RELOC_SYMBOL(vmlinux, vmlinux, mptcpv6_handle_mapped);
extern typeof(tcp_sock_ipv6_mapped_specific) tcp_sock_ipv6_mapped_specific
	 KLP_RELOC_SYMBOL(vmlinux, vmlinux, tcp_sock_ipv6_mapped_specific);
extern typeof(tcp_v6_restore_cb) tcp_v6_restore_cb
	 KLP_RELOC_SYMBOL(vmlinux, vmlinux, tcp_v6_restore_cb);
