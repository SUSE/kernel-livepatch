/*
 * livepatch_bsc1270371
 *
 * Fix for CVE-2026-53256, bsc#1270371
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

#if IS_ENABLED(CONFIG_BT_RFCOMM)

#if !IS_MODULE(CONFIG_BT_RFCOMM)
#error "Live patch supports only CONFIG=m"
#endif

#include "livepatch_bsc1270371.h"


/* klp-ccp: from net/bluetooth/rfcomm/sock.c */
#include <linux/compat.h>
#include <linux/export.h>
#include <linux/debugfs.h>
#include <linux/sched/signal.h>
#include <net/bluetooth/bluetooth.h>
#include <net/bluetooth/hci_core.h>
#include <net/bluetooth/l2cap.h>
#include <net/bluetooth/rfcomm.h>

/* klp-ccp: not from file */
#undef __RFCOMM_H
/* klp-ccp: from include/net/bluetooth/rfcomm.h */
#ifndef __RFCOMM_H

int  klpp_rfcomm_connect_ind(struct rfcomm_session *s, u8 channel,
							struct rfcomm_dlc **d);

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif /* __RFCOMM_H */

/* klp-ccp: from net/bluetooth/rfcomm/sock.c */
extern struct bt_sock_list rfcomm_sk_list;

extern void rfcomm_sk_data_ready(struct rfcomm_dlc *d, struct sk_buff *skb);

extern void rfcomm_sk_state_change(struct rfcomm_dlc *d, int err);

static struct sock *klpp_rfcomm_get_sock_by_channel(int state, u8 channel, bdaddr_t *src)
{
	struct sock *sk = NULL, *sk1 = NULL;

	read_lock(&rfcomm_sk_list.lock);

	sk_for_each(sk, &rfcomm_sk_list.head) {
		if (state && sk->sk_state != state)
			continue;

		if (rfcomm_pi(sk)->channel == channel) {
			/* Exact match. */
			if (!bacmp(&rfcomm_pi(sk)->src, src)) {
				sock_hold(sk);
				break;
			}

			/* Closest match */
			if (!bacmp(&rfcomm_pi(sk)->src, BDADDR_ANY)) {
				if (sk1)
					sock_put(sk1);

				sk1 = sk;
				sock_hold(sk1);
			}
		}
	}

	if (sk && sk1)
		sock_put(sk1);

	read_unlock(&rfcomm_sk_list.lock);

	return sk ? sk : sk1;
}

extern void rfcomm_sock_destruct(struct sock *sk);

extern void rfcomm_sock_init(struct sock *sk, struct sock *parent);

extern struct proto rfcomm_proto;

static struct sock *rfcomm_sock_alloc(struct net *net, struct socket *sock,
				      int proto, gfp_t prio, int kern)
{
	struct rfcomm_dlc *d;
	struct sock *sk;

	d = rfcomm_dlc_alloc(prio);
	if (!d)
		return NULL;

	sk = bt_sock_alloc(net, sock, &rfcomm_proto, proto, prio, kern);
	if (!sk) {
		rfcomm_dlc_free(d);
		return NULL;
	}

	d->data_ready   = rfcomm_sk_data_ready;
	d->state_change = rfcomm_sk_state_change;

	rfcomm_pi(sk)->dlc = d;
	d->owner = sk;

	sk->sk_destruct = rfcomm_sock_destruct;
	sk->sk_sndtimeo = RFCOMM_CONN_TIMEOUT;

	sk->sk_sndbuf = RFCOMM_MAX_CREDITS * RFCOMM_DEFAULT_MTU * 10;
	sk->sk_rcvbuf = RFCOMM_MAX_CREDITS * RFCOMM_DEFAULT_MTU * 10;

	bt_sock_link(&rfcomm_sk_list, sk);

	BT_DBG("sk %p", sk);
	return sk;
}

int klpp_rfcomm_connect_ind(struct rfcomm_session *s, u8 channel, struct rfcomm_dlc **d)
{
	struct sock *sk, *parent;
	bdaddr_t src, dst;
	bool defer_setup = false;
	int result = 0;

	BT_DBG("session %p channel %d", s, channel);

	rfcomm_session_getaddr(s, &src, &dst);

	/* Check if we have socket listening on channel */
	parent = klpp_rfcomm_get_sock_by_channel(BT_LISTEN, channel, &src);
	if (!parent)
		return 0;

	lock_sock(parent);

	if (parent->sk_state != BT_LISTEN)
		goto done;

	defer_setup = test_bit(BT_SK_DEFER_SETUP, &bt_sk(parent)->flags);

	/* Check for backlog size */
	if (sk_acceptq_is_full(parent)) {
		BT_DBG("backlog full %d", parent->sk_ack_backlog);
		goto done;
	}

	sk = rfcomm_sock_alloc(sock_net(parent), NULL, BTPROTO_RFCOMM, GFP_ATOMIC, 0);
	if (!sk)
		goto done;

	bt_sock_reclassify_lock(sk, BTPROTO_RFCOMM);

	rfcomm_sock_init(sk, parent);
	bacpy(&rfcomm_pi(sk)->src, &src);
	bacpy(&rfcomm_pi(sk)->dst, &dst);
	rfcomm_pi(sk)->channel = channel;

	sk->sk_state = BT_CONFIG;
	bt_accept_enqueue(parent, sk, true);

	/* Accept connection and return socket DLC */
	*d = rfcomm_pi(sk)->dlc;
	result = 1;

done:
	release_sock(parent);

	if (defer_setup)
		parent->sk_state_change(parent);

	sock_put(parent);

	return result;
}


#include <linux/livepatch.h>

extern typeof(bt_accept_enqueue) bt_accept_enqueue
	 KLP_RELOC_SYMBOL(rfcomm, bluetooth, bt_accept_enqueue);
extern typeof(bt_sock_alloc) bt_sock_alloc
	 KLP_RELOC_SYMBOL(rfcomm, bluetooth, bt_sock_alloc);
extern typeof(bt_sock_link) bt_sock_link
	 KLP_RELOC_SYMBOL(rfcomm, bluetooth, bt_sock_link);
extern typeof(bt_sock_reclassify_lock) bt_sock_reclassify_lock
	 KLP_RELOC_SYMBOL(rfcomm, bluetooth, bt_sock_reclassify_lock);
extern typeof(rfcomm_dlc_alloc) rfcomm_dlc_alloc
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_dlc_alloc);
extern typeof(rfcomm_dlc_free) rfcomm_dlc_free
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_dlc_free);
extern typeof(rfcomm_proto) rfcomm_proto
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_proto);
extern typeof(rfcomm_session_getaddr) rfcomm_session_getaddr
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_session_getaddr);
extern typeof(rfcomm_sk_data_ready) rfcomm_sk_data_ready
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_sk_data_ready);
extern typeof(rfcomm_sk_list) rfcomm_sk_list
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_sk_list);
extern typeof(rfcomm_sk_state_change) rfcomm_sk_state_change
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_sk_state_change);
extern typeof(rfcomm_sock_destruct) rfcomm_sock_destruct
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_sock_destruct);
extern typeof(rfcomm_sock_init) rfcomm_sock_init
	 KLP_RELOC_SYMBOL(rfcomm, rfcomm, rfcomm_sock_init);

#endif /* IS_ENABLED(CONFIG_BT_RFCOMM) */
