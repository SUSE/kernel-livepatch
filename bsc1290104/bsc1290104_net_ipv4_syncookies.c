/*
 * bsc1290104_net_ipv4_syncookies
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


/* klp-ccp: from net/ipv4/syncookies.c */
#include <linux/tcp.h>
#include <linux/siphash.h>
#include <linux/kernel.h>
#include <linux/export.h>
#include <net/secure_seq.h>
#include <net/tcp.h>

/* klp-ccp: from include/net/tcp.h */
struct sock *klpp_tcp_get_cookie_sock(struct sock *sk, struct sk_buff *skb,
				 struct request_sock *req,
				 struct dst_entry *dst, u32 tsoff);

/* klp-ccp: from net/ipv4/syncookies.c */
#include <net/route.h>

struct sock *klpp_tcp_get_cookie_sock(struct sock *sk, struct sk_buff *skb,
				 struct request_sock *req,
				 struct dst_entry *dst, u32 tsoff)
{
	struct inet_connection_sock *icsk = inet_csk(sk);
	struct sock *child;
	bool own_req;

	child = icsk->icsk_af_ops->syn_recv_sock(sk, skb, req, dst,
						 NULL, &own_req);
	if (child) {
		refcount_set(&req->rsk_refcnt, 1);
		tcp_sk(child)->tsoffset = tsoff;
		sock_rps_save_rxhash(child, skb);

		if (rsk_drop_req(req)) {
			reqsk_put(req);
			return child;
		}

		if (inet_csk_reqsk_queue_add(sk, req, child))
			return child;

		bh_unlock_sock(child);
		sock_put(child);
		reqsk_put(req);
		return NULL;
	}
	__reqsk_free(req);

	return NULL;
}

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL(sym, sec, ns)						\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL(sym, sec, ns)	KLPR____EXPORT_SYMBOL(sym, sec, ns)

#define KLPR__EXPORT_SYMBOL(sym, sec)	KLPR___EXPORT_SYMBOL(sym, sec, "")

#define KLPR_EXPORT_SYMBOL(sym)		KLPR__EXPORT_SYMBOL(sym, "")

/* klp-ccp: from net/ipv4/syncookies.c */
KLPR_EXPORT_SYMBOL(klpp_tcp_get_cookie_sock)


