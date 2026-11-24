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
#include <linux/export.h>
#include <linux/debugfs.h>
#include <linux/sched/signal.h>
#include <net/bluetooth/bluetooth.h>

/* klp-ccp: from include/net/bluetooth/bluetooth.h */
static void (*klpe_bt_sock_link)(struct bt_sock_list *l, struct sock *s);

static struct sock *(*klpe_bt_sock_alloc)(struct net *net, struct socket *sock,
			   struct proto *prot, int proto, gfp_t prio, int kern);

static void (*klpe_bt_accept_enqueue)(struct sock *parent, struct sock *sk, bool bh);

static void (*klpe_bt_sock_reclassify_lock)(struct sock *sk, int proto);

/* klp-ccp: from net/bluetooth/rfcomm/sock.c */
#include <net/bluetooth/hci_core.h>
#include <net/bluetooth/l2cap.h>
#include <net/bluetooth/rfcomm.h>

/* klp-ccp: not from file */
#undef __RFCOMM_H
/* klp-ccp: from include/net/bluetooth/rfcomm.h */
#ifndef __RFCOMM_H

static struct rfcomm_dlc *(*klpe_rfcomm_dlc_alloc)(gfp_t prio);
static void (*klpe_rfcomm_dlc_free)(struct rfcomm_dlc *d);

static void   (*klpe_rfcomm_session_getaddr)(struct rfcomm_session *s, bdaddr_t *src,
								bdaddr_t *dst);

int  klpp_rfcomm_connect_ind(struct rfcomm_session *s, u8 channel,
							struct rfcomm_dlc **d);

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif /* __RFCOMM_H */

/* klp-ccp: from net/bluetooth/rfcomm/sock.c */
static struct bt_sock_list (*klpe_rfcomm_sk_list);

static void (*klpe_rfcomm_sk_data_ready)(struct rfcomm_dlc *d, struct sk_buff *skb);

static void (*klpe_rfcomm_sk_state_change)(struct rfcomm_dlc *d, int err);

static struct sock *klpp_rfcomm_get_sock_by_channel(int state, u8 channel, bdaddr_t *src)
{
	struct sock *sk = NULL, *sk1 = NULL;

	read_lock(&(*klpe_rfcomm_sk_list).lock);

	sk_for_each(sk, &(*klpe_rfcomm_sk_list).head) {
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

	read_unlock(&(*klpe_rfcomm_sk_list).lock);

	return sk ? sk : sk1;
}

static void (*klpe_rfcomm_sock_destruct)(struct sock *sk);

static void (*klpe_rfcomm_sock_init)(struct sock *sk, struct sock *parent);

static struct proto (*klpe_rfcomm_proto);

static struct sock *klpr_rfcomm_sock_alloc(struct net *net, struct socket *sock,
				      int proto, gfp_t prio, int kern)
{
	struct rfcomm_dlc *d;
	struct sock *sk;

	d = (*klpe_rfcomm_dlc_alloc)(prio);
	if (!d)
		return NULL;

	sk = (*klpe_bt_sock_alloc)(net, sock, &(*klpe_rfcomm_proto), proto, prio, kern);
	if (!sk) {
		(*klpe_rfcomm_dlc_free)(d);
		return NULL;
	}

	d->data_ready   = (*klpe_rfcomm_sk_data_ready);
	d->state_change = (*klpe_rfcomm_sk_state_change);

	rfcomm_pi(sk)->dlc = d;
	d->owner = sk;

	sk->sk_destruct = (*klpe_rfcomm_sock_destruct);
	sk->sk_sndtimeo = RFCOMM_CONN_TIMEOUT;

	sk->sk_sndbuf = RFCOMM_MAX_CREDITS * RFCOMM_DEFAULT_MTU * 10;
	sk->sk_rcvbuf = RFCOMM_MAX_CREDITS * RFCOMM_DEFAULT_MTU * 10;

	(*klpe_bt_sock_link)(&(*klpe_rfcomm_sk_list), sk);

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

	(*klpe_rfcomm_session_getaddr)(s, &src, &dst);

	/* Check if we have socket listening on channel */
	parent = klpp_rfcomm_get_sock_by_channel(BT_LISTEN, channel, &src);
	if (!parent)
		return 0;

	bh_lock_sock(parent);

	if (parent->sk_state != BT_LISTEN)
		goto done;

	defer_setup = test_bit(BT_SK_DEFER_SETUP, &bt_sk(parent)->flags);

	/* Check for backlog size */
	if (sk_acceptq_is_full(parent)) {
		BT_DBG("backlog full %d", parent->sk_ack_backlog);
		goto done;
	}

	sk = klpr_rfcomm_sock_alloc(sock_net(parent), NULL, BTPROTO_RFCOMM, GFP_ATOMIC, 0);
	if (!sk)
		goto done;

	(*klpe_bt_sock_reclassify_lock)(sk, BTPROTO_RFCOMM);

	(*klpe_rfcomm_sock_init)(sk, parent);
	bacpy(&rfcomm_pi(sk)->src, &src);
	bacpy(&rfcomm_pi(sk)->dst, &dst);
	rfcomm_pi(sk)->channel = channel;

	sk->sk_state = BT_CONFIG;
	(*klpe_bt_accept_enqueue)(parent, sk, true);

	/* Accept connection and return socket DLC */
	*d = rfcomm_pi(sk)->dlc;
	result = 1;

done:
	bh_unlock_sock(parent);

	if (defer_setup)
		parent->sk_state_change(parent);

	sock_put(parent);

	return result;
}


#include <linux/kernel.h>
#include <linux/module.h>
#include "../kallsyms_relocs.h"

#define LP_MODULE "rfcomm"

static struct klp_kallsyms_reloc klp_funcs[] = {
	{ "bt_accept_enqueue", (void *)&klpe_bt_accept_enqueue, "bluetooth" },
	{ "bt_sock_alloc", (void *)&klpe_bt_sock_alloc, "bluetooth" },
	{ "bt_sock_link", (void *)&klpe_bt_sock_link, "bluetooth" },
	{ "bt_sock_reclassify_lock", (void *)&klpe_bt_sock_reclassify_lock,
	  "bluetooth" },
	{ "rfcomm_dlc_alloc", (void *)&klpe_rfcomm_dlc_alloc, "rfcomm" },
	{ "rfcomm_dlc_free", (void *)&klpe_rfcomm_dlc_free, "rfcomm" },
	{ "rfcomm_proto", (void *)&klpe_rfcomm_proto, "rfcomm" },
	{ "rfcomm_session_getaddr", (void *)&klpe_rfcomm_session_getaddr,
	  "rfcomm" },
	{ "rfcomm_sk_data_ready", (void *)&klpe_rfcomm_sk_data_ready,
	  "rfcomm" },
	{ "rfcomm_sk_list", (void *)&klpe_rfcomm_sk_list, "rfcomm" },
	{ "rfcomm_sk_state_change", (void *)&klpe_rfcomm_sk_state_change,
	  "rfcomm" },
	{ "rfcomm_sock_destruct", (void *)&klpe_rfcomm_sock_destruct,
	  "rfcomm" },
	{ "rfcomm_sock_init", (void *)&klpe_rfcomm_sock_init, "rfcomm" },
};

static int module_notify(struct notifier_block *nb,
			unsigned long action, void *data)
{
	struct module *mod = data;
	int ret;

	if (action != MODULE_STATE_COMING || strcmp(mod->name, LP_MODULE))
		return 0;
	mutex_lock(&module_mutex);
	ret = __klp_resolve_kallsyms_relocs(klp_funcs, ARRAY_SIZE(klp_funcs));
	mutex_unlock(&module_mutex);

	WARN(ret, "%s: delayed kallsyms lookup failed. System is broken and can crash.\n",
		__func__);

	return ret;
}

static struct notifier_block module_nb = {
	.notifier_call = module_notify,
	.priority = INT_MIN+1,
};

int livepatch_bsc1270371_init(void)
{
	int ret;

	mutex_lock(&module_mutex);
	if (find_module(LP_MODULE)) {
		ret = __klp_resolve_kallsyms_relocs(klp_funcs,
						    ARRAY_SIZE(klp_funcs));
		if (ret)
			goto out;
	}

	ret = register_module_notifier(&module_nb);
out:
	mutex_unlock(&module_mutex);
	return ret;
}

void livepatch_bsc1270371_cleanup(void)
{
	unregister_module_notifier(&module_nb);
}

#endif /* IS_ENABLED(CONFIG_BT_RFCOMM) */
