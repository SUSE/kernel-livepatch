/*
 * bsc1270383_net_netfilter_nf_nat_sip
 *
 * Fix for CVE-2026-52986, bsc#1270383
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


#include "livepatch_bsc1270383.h"


/* klp-ccp: from net/netfilter/nf_nat_sip.c */
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/inet.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <net/netfilter/nf_nat.h>
#include <net/netfilter/nf_nat_helper.h>

/* klp-ccp: from include/net/netfilter/nf_nat_helper.h */
static bool (*klpe_nf_nat_mangle_udp_packet)(struct sk_buff *skb, struct nf_conn *ct,
			      enum ip_conntrack_info ctinfo,
			      unsigned int protoff, unsigned int match_offset,
			      unsigned int match_len, const char *rep_buffer,
			      unsigned int rep_len);

/* klp-ccp: from net/netfilter/nf_nat_sip.c */
#include <net/netfilter/nf_conntrack_helper.h>

/* klp-ccp: from include/net/netfilter/nf_conntrack_helper.h */
static __printf(3,4)
void (*klpe_nf_ct_helper_log)(struct sk_buff *skb, const struct nf_conn *ct,
		      const char *fmt, ...);

/* klp-ccp: from net/netfilter/nf_nat_sip.c */
#include <net/netfilter/nf_conntrack_expect.h>
#include <net/netfilter/nf_conntrack_seqadj.h>
#include <linux/netfilter/nf_conntrack_sip.h>

/* klp-ccp: from include/linux/netfilter/nf_conntrack_sip.h */
#ifdef __KERNEL__

static int (*klpe_ct_sip_parse_request)(const struct nf_conn *ct, const char *dptr,
			 unsigned int datalen, unsigned int *matchoff,
			 unsigned int *matchlen, union nf_inet_addr *addr,
			 __be16 *port);

static int (*klpe_ct_sip_parse_header_uri)(const struct nf_conn *ct, const char *dptr,
			    unsigned int *dataoff, unsigned int datalen,
			    enum sip_header_types type, int *in_header,
			    unsigned int *matchoff, unsigned int *matchlen,
			    union nf_inet_addr *addr, __be16 *port);
static int (*klpe_ct_sip_parse_address_param)(const struct nf_conn *ct, const char *dptr,
			       unsigned int dataoff, unsigned int datalen,
			       const char *name, unsigned int *matchoff,
			       unsigned int *matchlen, union nf_inet_addr *addr,
			       bool delim);
static int (*klpe_ct_sip_parse_numerical_param)(const struct nf_conn *ct, const char *dptr,
				 unsigned int off, unsigned int datalen,
				 const char *name, unsigned int *matchoff,
				 unsigned int *matchen, unsigned int *val);

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif /* __KERNEL__ */

/* klp-ccp: from net/netfilter/nf_nat_sip.c */
static unsigned int (*klpe_mangle_packet)(struct sk_buff *skb, unsigned int protoff,
				  unsigned int dataoff,
				  const char **dptr, unsigned int *datalen,
				  unsigned int matchoff, unsigned int matchlen,
				  const char *buffer, unsigned int buflen);

static int (*klpe_sip_sprintf_addr)(const struct nf_conn *ct, char *buffer,
			    const union nf_inet_addr *addr, bool delim);

static int (*klpe_map_addr)(struct sk_buff *skb, unsigned int protoff,
		    unsigned int dataoff,
		    const char **dptr, unsigned int *datalen,
		    unsigned int matchoff, unsigned int matchlen,
		    union nf_inet_addr *addr, __be16 port);

static int (*klpe_map_sip_addr)(struct sk_buff *skb, unsigned int protoff,
			unsigned int dataoff,
			const char **dptr, unsigned int *datalen,
			enum sip_header_types type);

extern unsigned int klpp_nf_nat_sip(struct sk_buff *skb, unsigned int protoff,
			       unsigned int dataoff,
			       const char **dptr, unsigned int *datalen)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	enum ip_conntrack_dir dir = CTINFO2DIR(ctinfo);
	struct nf_ct_sip_master *ct_sip_info = nfct_help_data(ct);
	unsigned int coff, matchoff, matchlen;
	enum sip_header_types hdr;
	union nf_inet_addr addr;
	__be16 port;
	int request, in_header;

	/* Basic rules: requests and responses. */
	if (strncasecmp(*dptr, "SIP/2.0", strlen("SIP/2.0")) != 0) {
		if ((*klpe_ct_sip_parse_request)(ct, *dptr, *datalen,
					 &matchoff, &matchlen,
					 &addr, &port) > 0 &&
		    !(*klpe_map_addr)(skb, protoff, dataoff, dptr, datalen,
			      matchoff, matchlen, &addr, port)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle SIP message");
			return NF_DROP;
		}
		request = 1;
	} else
		request = 0;

	if (nf_ct_protonum(ct) == IPPROTO_TCP)
		hdr = SIP_HDR_VIA_TCP;
	else
		hdr = SIP_HDR_VIA_UDP;

	/* Translate topmost Via header and parameters */
	if ((*klpe_ct_sip_parse_header_uri)(ct, *dptr, NULL, *datalen,
				    hdr, NULL, &matchoff, &matchlen,
				    &addr, &port) > 0) {
		unsigned int olen, matchend, poff, plen, buflen, n;
		char buffer[INET6_ADDRSTRLEN + sizeof("[]:nnnnn")];

		/* We're only interested in headers related to this
		 * connection */
		if (request) {
			if (!nf_inet_addr_cmp(&addr,
					&ct->tuplehash[dir].tuple.src.u3) ||
			    port != ct->tuplehash[dir].tuple.src.u.udp.port)
				goto next;
		} else {
			if (!nf_inet_addr_cmp(&addr,
					&ct->tuplehash[dir].tuple.dst.u3) ||
			    port != ct->tuplehash[dir].tuple.dst.u.udp.port)
				goto next;
		}

		olen = *datalen;
		if (!(*klpe_map_addr)(skb, protoff, dataoff, dptr, datalen,
			      matchoff, matchlen, &addr, port)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle Via header");
			return NF_DROP;
		}

		matchend = matchoff + matchlen + *datalen - olen;

		/* The maddr= parameter (RFC 2361) specifies where to send
		 * the reply. */
		if ((*klpe_ct_sip_parse_address_param)(ct, *dptr, matchend, *datalen,
					       "maddr=", &poff, &plen,
					       &addr, true) > 0 &&
		    nf_inet_addr_cmp(&addr, &ct->tuplehash[dir].tuple.src.u3) &&
		    !nf_inet_addr_cmp(&addr, &ct->tuplehash[!dir].tuple.dst.u3)) {
			buflen = (*klpe_sip_sprintf_addr)(ct, buffer,
					&ct->tuplehash[!dir].tuple.dst.u3,
					true);
			if (!(*klpe_mangle_packet)(skb, protoff, dataoff, dptr, datalen,
					   poff, plen, buffer, buflen)) {
				(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle maddr");
				return NF_DROP;
			}
		}

		/* The received= parameter (RFC 2361) contains the address
		 * from which the server received the request. */
		if ((*klpe_ct_sip_parse_address_param)(ct, *dptr, matchend, *datalen,
					       "received=", &poff, &plen,
					       &addr, false) > 0 &&
		    nf_inet_addr_cmp(&addr, &ct->tuplehash[dir].tuple.dst.u3) &&
		    !nf_inet_addr_cmp(&addr, &ct->tuplehash[!dir].tuple.src.u3)) {
			buflen = (*klpe_sip_sprintf_addr)(ct, buffer,
					&ct->tuplehash[!dir].tuple.src.u3,
					false);
			if (!(*klpe_mangle_packet)(skb, protoff, dataoff, dptr, datalen,
					   poff, plen, buffer, buflen)) {
				(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle received");
				return NF_DROP;
			}
		}

		/* The rport= parameter (RFC 3581) contains the port number
		 * from which the server received the request. */
		if ((*klpe_ct_sip_parse_numerical_param)(ct, *dptr, matchend, *datalen,
						 "rport=", &poff, &plen,
						 &n) > 0 &&
		    n >= 1024 && n <= 65535 &&
		    htons(n) == ct->tuplehash[dir].tuple.dst.u.udp.port &&
		    htons(n) != ct->tuplehash[!dir].tuple.src.u.udp.port) {
			__be16 p = ct->tuplehash[!dir].tuple.src.u.udp.port;
			buflen = sprintf(buffer, "%u", ntohs(p));
			if (!(*klpe_mangle_packet)(skb, protoff, dataoff, dptr, datalen,
					   poff, plen, buffer, buflen)) {
				(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle rport");
				return NF_DROP;
			}
		}
	}

next:
	/* Translate Contact headers */
	coff = 0;
	in_header = 0;
	while ((*klpe_ct_sip_parse_header_uri)(ct, *dptr, &coff, *datalen,
				       SIP_HDR_CONTACT, &in_header,
				       &matchoff, &matchlen,
				       &addr, &port) > 0) {
		if (!(*klpe_map_addr)(skb, protoff, dataoff, dptr, datalen,
			      matchoff, matchlen,
			      &addr, port)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle contact");
			return NF_DROP;
		}
	}

	if (!(*klpe_map_sip_addr)(skb, protoff, dataoff, dptr, datalen, SIP_HDR_FROM) ||
	    !(*klpe_map_sip_addr)(skb, protoff, dataoff, dptr, datalen, SIP_HDR_TO)) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle SIP from/to");
		return NF_DROP;
	}

	/* Mangle destination port for Cisco phones, then fix up checksums */
	if (dir == IP_CT_DIR_REPLY && ct_sip_info->forced_dport) {
		struct udphdr *uh;

		if (!skb_make_writable(skb, skb->len)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle packet");
			return NF_DROP;
		}

		uh = (void *)skb->data + protoff;
		uh->dest = ct_sip_info->forced_dport;

		if (!(*klpe_nf_nat_mangle_udp_packet)(skb, ct, ctinfo, protoff,
					      0, 0, NULL, 0)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle packet");
			return NF_DROP;
		}
	}

	return NF_ACCEPT;
}


#include <linux/kernel.h>
#include <linux/module.h>
#include "../kallsyms_relocs.h"

#define LP_MODULE "nf_nat_sip"

static struct klp_kallsyms_reloc klp_funcs[] = {
	{ "ct_sip_parse_address_param",
	  (void *)&klpe_ct_sip_parse_address_param, "nf_conntrack_sip" },
	{ "ct_sip_parse_header_uri", (void *)&klpe_ct_sip_parse_header_uri,
	  "nf_conntrack_sip" },
	{ "ct_sip_parse_numerical_param",
	  (void *)&klpe_ct_sip_parse_numerical_param, "nf_conntrack_sip" },
	{ "ct_sip_parse_request", (void *)&klpe_ct_sip_parse_request,
	  "nf_conntrack_sip" },
	{ "mangle_packet", (void *)&klpe_mangle_packet, "nf_nat_sip" },
	{ "map_addr", (void *)&klpe_map_addr, "nf_nat_sip" },
	{ "map_sip_addr", (void *)&klpe_map_sip_addr, "nf_nat_sip" },
	{ "sip_sprintf_addr", (void *)&klpe_sip_sprintf_addr, "nf_nat_sip" },
	{ "nf_ct_helper_log", (void *)&klpe_nf_ct_helper_log, "nf_conntrack" },
	{ "nf_nat_mangle_udp_packet", (void *)&klpe_nf_nat_mangle_udp_packet,
	  "nf_nat" },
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

int bsc1270383_net_netfilter_nf_nat_sip_init(void)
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

void bsc1270383_net_netfilter_nf_nat_sip_cleanup(void)
{
	unregister_module_notifier(&module_nb);
}
