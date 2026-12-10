/*
 * bsc1270383_net_netfilter_nf_conntrack_sip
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


/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/ctype.h>
#include <linux/skbuff.h>
#include <linux/inet.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/netfilter.h>
#include <net/netfilter/nf_conntrack.h>

/* klp-ccp: from include/net/netfilter/nf_conntrack.h */
static void (*klpe___nf_ct_refresh_acct)(struct nf_conn *ct, enum ip_conntrack_info ctinfo,
			  const struct sk_buff *skb,
			  unsigned long extra_jiffies, int do_acct);

static inline void klpr_nf_ct_refresh(struct nf_conn *ct,
				 const struct sk_buff *skb,
				 unsigned long extra_jiffies)
{
	(*klpe___nf_ct_refresh_acct)(ct, 0, skb, extra_jiffies, 0);
}

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
#include <net/netfilter/nf_conntrack_core.h>

/* klp-ccp: from include/net/netfilter/nf_conntrack_expect.h */
static struct nf_conntrack_expect *(*klpe_nf_ct_expect_alloc)(struct nf_conn *me);
static void (*klpe_nf_ct_expect_init)(struct nf_conntrack_expect *, unsigned int, u_int8_t,
		       const union nf_inet_addr *,
		       const union nf_inet_addr *,
		       u_int8_t, const __be16 *, const __be16 *);
static void (*klpe_nf_ct_expect_put)(struct nf_conntrack_expect *exp);
static int (*klpe_nf_ct_expect_related_report)(struct nf_conntrack_expect *expect, 
				u32 portid, int report);
static inline int klpr_nf_ct_expect_related(struct nf_conntrack_expect *expect)
{
	return (*klpe_nf_ct_expect_related_report)(expect, 0, 0);
}

/* klp-ccp: from include/net/netfilter/nf_conntrack_core.h */
static spinlock_t (*klpe_nf_conntrack_expect_lock);

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
#include <net/netfilter/nf_conntrack_expect.h>
#include <net/netfilter/nf_conntrack_helper.h>

/* klp-ccp: from include/net/netfilter/nf_conntrack_helper.h */
static __printf(3,4)
void (*klpe_nf_ct_helper_log)(struct sk_buff *skb, const struct nf_conn *ct,
		      const char *fmt, ...);

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
#include <net/netfilter/nf_conntrack_zones.h>
#include <linux/netfilter/nf_conntrack_sip.h>

/* klp-ccp: from include/linux/netfilter/nf_conntrack_sip.h */
#ifdef __KERNEL__

static const struct nf_nat_sip_hooks *(*klpe_nf_nat_sip_hooks);

int klpp_ct_sip_parse_request(const struct nf_conn *ct, const char *dptr,
			 unsigned int datalen, unsigned int *matchoff,
			 unsigned int *matchlen, union nf_inet_addr *addr,
			 __be16 *port);
static int (*klpe_ct_sip_get_header)(const struct nf_conn *ct, const char *dptr,
		      unsigned int dataoff, unsigned int datalen,
		      enum sip_header_types type, unsigned int *matchoff,
		      unsigned int *matchlen);
int klpp_ct_sip_parse_header_uri(const struct nf_conn *ct, const char *dptr,
			    unsigned int *dataoff, unsigned int datalen,
			    enum sip_header_types type, int *in_header,
			    unsigned int *matchoff, unsigned int *matchlen,
			    union nf_inet_addr *addr, __be16 *port);

int klpp_ct_sip_parse_numerical_param(const struct nf_conn *ct, const char *dptr,
				 unsigned int off, unsigned int datalen,
				 const char *name, unsigned int *matchoff,
				 unsigned int *matchen, unsigned int *val);

static int (*klpe_ct_sip_get_sdp_header)(const struct nf_conn *ct, const char *dptr,
			  unsigned int dataoff, unsigned int datalen,
			  enum sdp_header_types type,
			  enum sdp_header_types term,
			  unsigned int *matchoff, unsigned int *matchlen);

#else
#error "klp-ccp: a preceeding branch should have been taken"
#endif /* __KERNEL__ */

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
static unsigned int (*klpe_sip_timeout) ;

static int (*klpe_sip_direct_signalling) ;

static const struct nf_nat_sip_hooks *(*klpe_nf_nat_sip_hooks);

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL0(sym, sec)					\
	static typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL0 KLPR____EXPORT_SYMBOL0

#define KLPR_EXPORT_SYMBOL_GPL0(sym)					\
	KLPR___EXPORT_SYMBOL0(sym, "_gpl")

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
KLPR_EXPORT_SYMBOL_GPL0((*klpe_nf_nat_sip_hooks))

static int string_len(const struct nf_conn *ct, const char *dptr,
		      const char *limit, int *shift)
{
	int len = 0;

	while (dptr < limit && isalpha(*dptr)) {
		dptr++;
		len++;
	}
	return len;
}

static int (*klpe_sip_parse_addr)(const struct nf_conn *ct, const char *cp,
			  const char **endp, union nf_inet_addr *addr,
			  const char *limit, bool delim);

static bool klpp_sip_parse_port(const char *dptr, const char **endp,
			   const char *limit, __be16 *port)
{
	unsigned int p = 0;
	int len = 0;

	if (dptr >= limit)
		return false;

	if (*dptr != ':') {
		if (port)
			*port = htons(SIP_PORT);
		if (endp)
			*endp = dptr;
		return true;
	}

	dptr++; /* skip ':' */

	while (dptr < limit && isdigit(*dptr)) {
		p = p * 10 + (*dptr - '0');
		dptr++;
		len++;
		if (len > 5) /* max "65535" */
			return false;
	}

	if (len == 0)
		return false;

	/* reached limit while parsing port */
	if (dptr >= limit)
		return false;

	if (p < 1024 || p > 65535)
		return false;

	if (port)
		*port = htons(p);

	if (endp)
		*endp = dptr;

	return true;
}

extern int klpp_epaddr_len(const struct nf_conn *ct, const char *dptr,
		      const char *limit, int *shift)
{
	union nf_inet_addr addr;
	const char *aux = dptr;

	if (!(*klpe_sip_parse_addr)(ct, dptr, &dptr, &addr, limit, true)) {
		pr_debug("ip: %s parse failed.!\n", dptr);
		return 0;
	}

	if (!klpp_sip_parse_port(dptr, &dptr, limit, NULL))
		return 0;
	return dptr - aux;
}

static int (*klpe_skp_epaddr_len)(const struct nf_conn *ct, const char *dptr,
			  const char *limit, int *shift);

static unsigned int klpp_sip_strtouint(const char *cp, unsigned int len, char **endp)
{
	const unsigned int max = sizeof("4294967295");
	unsigned int olen = len;
	const char *s = cp;
	u64 result = 0;

	if (len > max)
		len = max;

	while (olen > 0 && isdigit(*s)) {
		unsigned int value;

		if (len == 0)
			goto err;

		value = *s - '0';
		result = result * 10 + value;

		if (result > UINT_MAX)
			goto err;
		s++;
		len--;
		olen--;
	}

	if (endp)
		*endp = (char *)s;

	return result;
err:
	if (endp)
		*endp = (char *)cp;
	return 0;
}

int klpp_ct_sip_parse_request(const struct nf_conn *ct,
			 const char *dptr, unsigned int datalen,
			 unsigned int *matchoff, unsigned int *matchlen,
			 union nf_inet_addr *addr, __be16 *port)
{
	const char *start = dptr, *limit = dptr + datalen, *end;
	unsigned int mlen;
	int shift = 0;

	/* Skip method and following whitespace */
	mlen = string_len(ct, dptr, limit, NULL);
	if (!mlen)
		return 0;
	dptr += mlen;
	if (++dptr >= limit)
		return 0;

	/* Find SIP URI */
	for (; dptr < limit - strlen("sip:"); dptr++) {
		if (*dptr == '\r' || *dptr == '\n')
			return -1;
		if (strncasecmp(dptr, "sip:", strlen("sip:")) == 0) {
			dptr += strlen("sip:");
			break;
		}
	}
	if (!(*klpe_skp_epaddr_len)(ct, dptr, limit, &shift))
		return 0;
	dptr += shift;

	if (!(*klpe_sip_parse_addr)(ct, dptr, &end, addr, limit, true))
		return -1;
	if (!klpp_sip_parse_port(end, &end, limit, port))
		return -1;

	if (end == dptr)
		return 0;
	*matchoff = dptr - start;
	*matchlen = end - dptr;
	return 1;
}

/* klp-ccp: from include/linux/export.h */
#define KLPR____EXPORT_SYMBOL1(sym, sec)					\
	extern typeof(sym) sym;

#define KLPR___EXPORT_SYMBOL1 KLPR____EXPORT_SYMBOL1

#define KLPR_EXPORT_SYMBOL_GPL1(sym)					\
	KLPR___EXPORT_SYMBOL1(sym, "_gpl")

/* klp-ccp: from net/netfilter/nf_conntrack_sip.c */
KLPR_EXPORT_SYMBOL_GPL1(klpp_ct_sip_parse_request)

static const struct sip_header (*klpe_ct_sip_hdrs)[];

static const char *(*klpe_ct_sip_header_search)(const char *dptr, const char *limit,
					const char *needle, unsigned int len);

static int (*klpe_ct_sip_get_header)(const struct nf_conn *ct, const char *dptr,
		      unsigned int dataoff, unsigned int datalen,
		      enum sip_header_types type,
		      unsigned int *matchoff, unsigned int *matchlen);

KLPR_EXPORT_SYMBOL_GPL0((*klpe_ct_sip_get_header))

static int klpr_ct_sip_next_header(const struct nf_conn *ct, const char *dptr,
			      unsigned int dataoff, unsigned int datalen,
			      enum sip_header_types type,
			      unsigned int *matchoff, unsigned int *matchlen)
{
	const struct sip_header *hdr = &(*klpe_ct_sip_hdrs)[type];
	const char *start = dptr, *limit = dptr + datalen;
	int shift = 0;

	dptr += dataoff;

	dptr = (*klpe_ct_sip_header_search)(dptr, limit, ",", strlen(","));
	if (!dptr)
		return 0;

	dptr = (*klpe_ct_sip_header_search)(dptr, limit, hdr->search, hdr->slen);
	if (!dptr)
		return 0;
	dptr += hdr->slen;

	*matchoff = dptr - start;
	*matchlen = hdr->match_len(ct, dptr, limit, &shift);
	if (!*matchlen)
		return -1;
	*matchoff += shift;
	return 1;
}

static int klpr_ct_sip_walk_headers(const struct nf_conn *ct, const char *dptr,
			       unsigned int dataoff, unsigned int datalen,
			       enum sip_header_types type, int *in_header,
			       unsigned int *matchoff, unsigned int *matchlen)
{
	int ret;

	if (in_header && *in_header) {
		while (1) {
			ret = klpr_ct_sip_next_header(ct, dptr, dataoff, datalen,
						 type, matchoff, matchlen);
			if (ret > 0)
				return ret;
			if (ret == 0)
				break;
			dataoff += *matchoff;
		}
		*in_header = 0;
	}

	while (1) {
		ret = (*klpe_ct_sip_get_header)(ct, dptr, dataoff, datalen,
					type, matchoff, matchlen);
		if (ret > 0)
			break;
		if (ret == 0)
			return ret;
		dataoff += *matchoff;
	}

	if (in_header)
		*in_header = 1;
	return 1;
}

int klpp_ct_sip_parse_header_uri(const struct nf_conn *ct, const char *dptr,
			    unsigned int *dataoff, unsigned int datalen,
			    enum sip_header_types type, int *in_header,
			    unsigned int *matchoff, unsigned int *matchlen,
			    union nf_inet_addr *addr, __be16 *port)
{
	const char *c, *limit = dptr + datalen;
	int ret;

	ret = klpr_ct_sip_walk_headers(ct, dptr, dataoff ? *dataoff : 0, datalen,
				  type, in_header, matchoff, matchlen);
	WARN_ON(ret < 0);
	if (ret == 0)
		return ret;

	if (!(*klpe_sip_parse_addr)(ct, dptr + *matchoff, &c, addr, limit, true))
		return -1;
	if (!klpp_sip_parse_port(c, &c, limit, port))
		return -1;

	if (dataoff)
		*dataoff = c - dptr;
	return 1;
}
KLPR_EXPORT_SYMBOL_GPL1(klpp_ct_sip_parse_header_uri)

int klpp_ct_sip_parse_numerical_param(const struct nf_conn *ct, const char *dptr,
				 unsigned int dataoff, unsigned int datalen,
				 const char *name,
				 unsigned int *matchoff, unsigned int *matchlen,
				 unsigned int *val)
{
	const char *limit = dptr + datalen;
	const char *start;
	char *end;

	limit = (*klpe_ct_sip_header_search)(dptr + dataoff, limit, ",", strlen(","));
	if (!limit)
		limit = dptr + datalen;

	start = (*klpe_ct_sip_header_search)(dptr + dataoff, limit, name, strlen(name));
	if (!start)
		return 0;

	start += strlen(name);
	*val = klpp_sip_strtouint(start, limit - start, (char **)&end);
	if (start == end)
		return 0;
	if (matchoff && matchlen) {
		*matchoff = start - dptr;
		*matchlen = end - start;
	}
	return 1;
}
KLPR_EXPORT_SYMBOL_GPL1(klpp_ct_sip_parse_numerical_param)

static int (*klpe_ct_sip_parse_transport)(struct nf_conn *ct, const char *dptr,
				  unsigned int dataoff, unsigned int datalen,
				  u8 *proto);

static int (*klpe_sdp_parse_addr)(const struct nf_conn *ct, const char *cp,
			  const char **endp, union nf_inet_addr *addr,
			  const char *limit);

static int (*klpe_ct_sip_get_sdp_header)(const struct nf_conn *ct, const char *dptr,
			  unsigned int dataoff, unsigned int datalen,
			  enum sdp_header_types type,
			  enum sdp_header_types term,
			  unsigned int *matchoff, unsigned int *matchlen);

KLPR_EXPORT_SYMBOL_GPL0((*klpe_ct_sip_get_sdp_header))

static int klpr_ct_sip_parse_sdp_addr(const struct nf_conn *ct, const char *dptr,
				 unsigned int dataoff, unsigned int datalen,
				 enum sdp_header_types type,
				 enum sdp_header_types term,
				 unsigned int *matchoff, unsigned int *matchlen,
				 union nf_inet_addr *addr)
{
	int ret;

	ret = (*klpe_ct_sip_get_sdp_header)(ct, dptr, dataoff, datalen, type, term,
				    matchoff, matchlen);
	if (ret <= 0)
		return ret;

	if (!(*klpe_sdp_parse_addr)(ct, dptr + *matchoff, NULL, addr,
			    dptr + *matchoff + *matchlen))
		return -1;
	return 1;
}

static int klpr_refresh_signalling_expectation(struct nf_conn *ct,
					  union nf_inet_addr *addr,
					  u8 proto, __be16 port,
					  unsigned int expires)
{
	struct nf_conn_help *help = nfct_help(ct);
	struct nf_conntrack_expect *exp;
	struct hlist_node *next;
	int found = 0;

	spin_lock_bh(&(*klpe_nf_conntrack_expect_lock));
	hlist_for_each_entry_safe(exp, next, &help->expectations, lnode) {
		if (exp->class != SIP_EXPECT_SIGNALLING ||
		    !nf_inet_addr_cmp(&exp->tuple.dst.u3, addr) ||
		    exp->tuple.dst.protonum != proto ||
		    exp->tuple.dst.u.udp.port != port)
			continue;
		if (mod_timer_pending(&exp->timeout, jiffies + expires * HZ)) {
			exp->flags &= ~NF_CT_EXPECT_INACTIVE;
			found = 1;
			break;
		}
	}
	spin_unlock_bh(&(*klpe_nf_conntrack_expect_lock));
	return found;
}

static void (*klpe_flush_expectations)(struct nf_conn *ct, bool media);

static int (*klpe_set_expected_rtp_rtcp)(struct sk_buff *skb, unsigned int protoff,
				 unsigned int dataoff,
				 const char **dptr, unsigned int *datalen,
				 union nf_inet_addr *daddr, __be16 port,
				 enum sip_expectation_classes class,
				 unsigned int mediaoff, unsigned int medialen);

static const struct sdp_media_type (*klpe_sdp_media_types)[3];

static const struct sdp_media_type *klpr_sdp_media_type(const char *dptr,
						   unsigned int matchoff,
						   unsigned int matchlen)
{
	const struct sdp_media_type *t;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE((*klpe_sdp_media_types)); i++) {
		t = &(*klpe_sdp_media_types)[i];
		if (matchlen < t->len ||
		    strncmp(dptr + matchoff, t->name, t->len))
			continue;
		return t;
	}
	return NULL;
}

extern int klpp_process_sdp(struct sk_buff *skb, unsigned int protoff,
		       unsigned int dataoff,
		       const char **dptr, unsigned int *datalen,
		       unsigned int cseq)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned int matchoff, matchlen;
	unsigned int mediaoff, medialen;
	unsigned int sdpoff;
	unsigned int caddr_len, maddr_len;
	unsigned int i;
	union nf_inet_addr caddr, maddr, rtp_addr;
	const struct nf_nat_sip_hooks *hooks;
	unsigned int port;
	const struct sdp_media_type *t;
	int ret = NF_ACCEPT;
	bool have_rtp_addr = false;

	hooks = rcu_dereference((*klpe_nf_nat_sip_hooks));

	/* Find beginning of session description */
	if ((*klpe_ct_sip_get_sdp_header)(ct, *dptr, 0, *datalen,
				  SDP_HDR_VERSION, SDP_HDR_UNSPEC,
				  &matchoff, &matchlen) <= 0)
		return NF_ACCEPT;
	sdpoff = matchoff;

	/* The connection information is contained in the session description
	 * and/or once per media description. The first media description marks
	 * the end of the session description. */
	caddr_len = 0;
	if (klpr_ct_sip_parse_sdp_addr(ct, *dptr, sdpoff, *datalen,
				  SDP_HDR_CONNECTION, SDP_HDR_MEDIA,
				  &matchoff, &matchlen, &caddr) > 0) {
		caddr_len = matchlen;
		memcpy(&rtp_addr, &caddr, sizeof(rtp_addr));
		have_rtp_addr = true;
	}

	mediaoff = sdpoff;
	for (i = 0; i < ARRAY_SIZE((*klpe_sdp_media_types)); ) {
		char *end;

		if ((*klpe_ct_sip_get_sdp_header)(ct, *dptr, mediaoff, *datalen,
					  SDP_HDR_MEDIA, SDP_HDR_UNSPEC,
					  &mediaoff, &medialen) <= 0)
			break;

		/* Get media type and port number. A media port value of zero
		 * indicates an inactive stream. */
		t = klpr_sdp_media_type(*dptr, mediaoff, medialen);
		if (!t) {
			mediaoff += medialen;
			continue;
		}
		mediaoff += t->len;
		medialen -= t->len;

		port = klpp_sip_strtouint(*dptr + mediaoff, *datalen - mediaoff, (char **)&end);
		if (port == 0 || *dptr + mediaoff == end)
			continue;
		if (port < 1024 || port > 65535) {
			(*klpe_nf_ct_helper_log)(skb, ct, "wrong port %u", port);
			return NF_DROP;
		}

		/* The media description overrides the session description. */
		maddr_len = 0;
		if (klpr_ct_sip_parse_sdp_addr(ct, *dptr, mediaoff, *datalen,
					  SDP_HDR_CONNECTION, SDP_HDR_MEDIA,
					  &matchoff, &matchlen, &maddr) > 0) {
			maddr_len = matchlen;
			memcpy(&rtp_addr, &maddr, sizeof(rtp_addr));
			have_rtp_addr = true;
		} else if (caddr_len) {
			memcpy(&rtp_addr, &caddr, sizeof(rtp_addr));
			have_rtp_addr = true;
		} else {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse SDP message");
			return NF_DROP;
		}

		ret = (*klpe_set_expected_rtp_rtcp)(skb, protoff, dataoff,
					    dptr, datalen,
					    &rtp_addr, htons(port), t->class,
					    mediaoff, medialen);
		if (ret != NF_ACCEPT) {
			(*klpe_nf_ct_helper_log)(skb, ct,
					 "cannot add expectation for voice");
			return ret;
		}

		/* Update media connection address if present */
		if (maddr_len && hooks && ct->status & IPS_NAT_MASK) {
			ret = hooks->sdp_addr(skb, protoff, dataoff,
					      dptr, datalen, mediaoff,
					      SDP_HDR_CONNECTION,
					      SDP_HDR_MEDIA,
					      &rtp_addr);
			if (ret != NF_ACCEPT) {
				(*klpe_nf_ct_helper_log)(skb, ct, "cannot mangle SDP");
				return ret;
			}
		}
		i++;
	}

	/* Update session connection and owner addresses */
	hooks = rcu_dereference((*klpe_nf_nat_sip_hooks));
	if (hooks && ct->status & IPS_NAT_MASK && have_rtp_addr)
		ret = hooks->sdp_session(skb, protoff, dataoff,
					 dptr, datalen, sdpoff,
					 &rtp_addr);

	return ret;
}

extern int klpp_process_register_request(struct sk_buff *skb, unsigned int protoff,
				    unsigned int dataoff,
				    const char **dptr, unsigned int *datalen,
				    unsigned int cseq)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	struct nf_ct_sip_master *ct_sip_info = nfct_help_data(ct);
	enum ip_conntrack_dir dir = CTINFO2DIR(ctinfo);
	unsigned int matchoff, matchlen;
	struct nf_conntrack_expect *exp;
	union nf_inet_addr *saddr, daddr;
	const struct nf_nat_sip_hooks *hooks;
	__be16 port;
	u8 proto;
	unsigned int expires = 0;
	int ret;

	/* Expected connections can not register again. */
	if (ct->status & IPS_EXPECTED)
		return NF_ACCEPT;

	/* We must check the expiration time: a value of zero signals the
	 * registrar to release the binding. We'll remove our expectation
	 * when receiving the new bindings in the response, but we don't
	 * want to create new ones.
	 *
	 * The expiration time may be contained in Expires: header, the
	 * Contact: header parameters or the URI parameters.
	 */
	if ((*klpe_ct_sip_get_header)(ct, *dptr, 0, *datalen, SIP_HDR_EXPIRES,
			      &matchoff, &matchlen) > 0)
		expires = klpp_sip_strtouint(*dptr + matchoff, *datalen - matchoff, NULL);

	ret = klpp_ct_sip_parse_header_uri(ct, *dptr, NULL, *datalen,
				      SIP_HDR_CONTACT, NULL,
				      &matchoff, &matchlen, &daddr, &port);
	if (ret < 0) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse contact");
		return NF_DROP;
	} else if (ret == 0)
		return NF_ACCEPT;

	/* We don't support third-party registrations */
	if (!nf_inet_addr_cmp(&ct->tuplehash[dir].tuple.src.u3, &daddr))
		return NF_ACCEPT;

	if ((*klpe_ct_sip_parse_transport)(ct, *dptr, matchoff + matchlen, *datalen,
				   &proto) == 0)
		return NF_ACCEPT;

	if (klpp_ct_sip_parse_numerical_param(ct, *dptr,
					 matchoff + matchlen, *datalen,
					 "expires=", NULL, NULL, &expires) < 0) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse expires");
		return NF_DROP;
	}

	if (expires == 0) {
		ret = NF_ACCEPT;
		goto store_cseq;
	}

	exp = (*klpe_nf_ct_expect_alloc)(ct);
	if (!exp) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot alloc expectation");
		return NF_DROP;
	}

	saddr = NULL;
	if ((*klpe_sip_direct_signalling))
		saddr = &ct->tuplehash[!dir].tuple.src.u3;

	(*klpe_nf_ct_expect_init)(exp, SIP_EXPECT_SIGNALLING, nf_ct_l3num(ct),
			  saddr, &daddr, proto, NULL, &port);
	exp->timeout.expires = (*klpe_sip_timeout) * HZ;
	exp->helper = nfct_help(ct)->helper;
	exp->flags = NF_CT_EXPECT_PERMANENT | NF_CT_EXPECT_INACTIVE;

	hooks = rcu_dereference((*klpe_nf_nat_sip_hooks));
	if (hooks && ct->status & IPS_NAT_MASK)
		ret = hooks->expect(skb, protoff, dataoff, dptr, datalen,
				    exp, matchoff, matchlen);
	else {
		if (klpr_nf_ct_expect_related(exp) != 0) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot add expectation");
			ret = NF_DROP;
		} else
			ret = NF_ACCEPT;
	}
	(*klpe_nf_ct_expect_put)(exp);

store_cseq:
	if (ret == NF_ACCEPT)
		ct_sip_info->register_cseq = cseq;
	return ret;
}

extern int klpp_process_register_response(struct sk_buff *skb, unsigned int protoff,
				     unsigned int dataoff,
				     const char **dptr, unsigned int *datalen,
				     unsigned int cseq, unsigned int code)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	struct nf_ct_sip_master *ct_sip_info = nfct_help_data(ct);
	enum ip_conntrack_dir dir = CTINFO2DIR(ctinfo);
	union nf_inet_addr addr;
	__be16 port;
	u8 proto;
	unsigned int matchoff, matchlen, coff = 0;
	unsigned int expires = 0;
	int in_contact = 0, ret;

	/* According to RFC 3261, "UAs MUST NOT send a new registration until
	 * they have received a final response from the registrar for the
	 * previous one or the previous REGISTER request has timed out".
	 *
	 * However, some servers fail to detect retransmissions and send late
	 * responses, so we store the sequence number of the last valid
	 * request and compare it here.
	 */
	if (ct_sip_info->register_cseq != cseq)
		return NF_ACCEPT;

	if (code >= 100 && code <= 199)
		return NF_ACCEPT;
	if (code < 200 || code > 299)
		goto flush;

	if ((*klpe_ct_sip_get_header)(ct, *dptr, 0, *datalen, SIP_HDR_EXPIRES,
			      &matchoff, &matchlen) > 0)
		expires = klpp_sip_strtouint(*dptr + matchoff, *datalen - matchoff, NULL);

	while (1) {
		unsigned int c_expires = expires;

		ret = klpp_ct_sip_parse_header_uri(ct, *dptr, &coff, *datalen,
					      SIP_HDR_CONTACT, &in_contact,
					      &matchoff, &matchlen,
					      &addr, &port);
		if (ret < 0) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse contact");
			return NF_DROP;
		} else if (ret == 0)
			break;

		/* We don't support third-party registrations */
		if (!nf_inet_addr_cmp(&ct->tuplehash[dir].tuple.dst.u3, &addr))
			continue;

		if ((*klpe_ct_sip_parse_transport)(ct, *dptr, matchoff + matchlen,
					   *datalen, &proto) == 0)
			continue;

		ret = klpp_ct_sip_parse_numerical_param(ct, *dptr,
						   matchoff + matchlen,
						   *datalen, "expires=",
						   NULL, NULL, &c_expires);
		if (ret < 0) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse expires");
			return NF_DROP;
		}
		if (c_expires == 0)
			break;
		if (klpr_refresh_signalling_expectation(ct, &addr, proto, port,
						   c_expires))
			return NF_ACCEPT;
	}

flush:
	(*klpe_flush_expectations)(ct, false);
	return NF_ACCEPT;
}

static const struct sip_handler (*klpe_sip_handlers)[6];

static int klpp_process_sip_response(struct sk_buff *skb, unsigned int protoff,
				unsigned int dataoff,
				const char **dptr, unsigned int *datalen)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned int matchoff, matchlen, matchend;
	unsigned int code, cseq, i;
	char *end;

	if (*datalen < strlen("SIP/2.0 200"))
		return NF_ACCEPT;
	code = klpp_sip_strtouint(*dptr + strlen("SIP/2.0 "),
			     *datalen - strlen("SIP/2.0 "), NULL);
	if (!code) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot get code");
		return NF_DROP;
	}

	if ((*klpe_ct_sip_get_header)(ct, *dptr, 0, *datalen, SIP_HDR_CSEQ,
			      &matchoff, &matchlen) <= 0) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse cseq");
		return NF_DROP;
	}
	cseq = klpp_sip_strtouint(*dptr + matchoff, *datalen - matchoff, (char **)&end);
	if (*dptr + matchoff == end) {
		(*klpe_nf_ct_helper_log)(skb, ct, "cannot get cseq");
		return NF_DROP;
	}
	matchend = matchoff + matchlen + 1;

	for (i = 0; i < ARRAY_SIZE((*klpe_sip_handlers)); i++) {
		const struct sip_handler *handler;

		handler = &(*klpe_sip_handlers)[i];
		if (handler->response == NULL)
			continue;
		if (*datalen < matchend + handler->len ||
		    strncasecmp(*dptr + matchend, handler->method, handler->len))
			continue;
		return handler->response(skb, protoff, dataoff, dptr, datalen,
					 cseq, code);
	}
	return NF_ACCEPT;
}

static int klpp_process_sip_request(struct sk_buff *skb, unsigned int protoff,
			       unsigned int dataoff,
			       const char **dptr, unsigned int *datalen)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	struct nf_ct_sip_master *ct_sip_info = nfct_help_data(ct);
	enum ip_conntrack_dir dir = CTINFO2DIR(ctinfo);
	unsigned int matchoff, matchlen;
	unsigned int cseq, i;
	union nf_inet_addr addr;
	__be16 port;

	/* Many Cisco IP phones use a high source port for SIP requests, but
	 * listen for the response on port 5060.  If we are the local
	 * router for one of these phones, save the port number from the
	 * Via: header so that nf_nat_sip can redirect the responses to
	 * the correct port.
	 */
	if (klpp_ct_sip_parse_header_uri(ct, *dptr, NULL, *datalen,
				    SIP_HDR_VIA_UDP, NULL, &matchoff,
				    &matchlen, &addr, &port) > 0 &&
	    port != ct->tuplehash[dir].tuple.src.u.udp.port &&
	    nf_inet_addr_cmp(&addr, &ct->tuplehash[dir].tuple.src.u3))
		ct_sip_info->forced_dport = port;

	for (i = 0; i < ARRAY_SIZE((*klpe_sip_handlers)); i++) {
		const struct sip_handler *handler;
		char *end;

		handler = &(*klpe_sip_handlers)[i];
		if (handler->request == NULL)
			continue;
		if (*datalen < handler->len + 2 ||
		    strncasecmp(*dptr, handler->method, handler->len))
			continue;
		if ((*dptr)[handler->len] != ' ' ||
		    !isalpha((*dptr)[handler->len+1]))
			continue;

		if ((*klpe_ct_sip_get_header)(ct, *dptr, 0, *datalen, SIP_HDR_CSEQ,
				      &matchoff, &matchlen) <= 0) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot parse cseq");
			return NF_DROP;
		}
		cseq = klpp_sip_strtouint(*dptr + matchoff, *datalen - matchoff, (char **)&end);
		if (*dptr + matchoff == end) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot get cseq");
			return NF_DROP;
		}

		return handler->request(skb, protoff, dataoff, dptr, datalen,
					cseq);
	}
	return NF_ACCEPT;
}

extern int klpp_process_sip_msg(struct sk_buff *skb, struct nf_conn *ct,
			   unsigned int protoff, unsigned int dataoff,
			   const char **dptr, unsigned int *datalen)
{
	const struct nf_nat_sip_hooks *hooks;
	int ret;

	if (strncasecmp(*dptr, "SIP/2.0 ", strlen("SIP/2.0 ")) != 0)
		ret = klpp_process_sip_request(skb, protoff, dataoff, dptr, datalen);
	else
		ret = klpp_process_sip_response(skb, protoff, dataoff, dptr, datalen);

	if (ret == NF_ACCEPT && ct->status & IPS_NAT_MASK) {
		hooks = rcu_dereference((*klpe_nf_nat_sip_hooks));
		if (hooks && !hooks->msg(skb, protoff, dataoff,
					 dptr, datalen)) {
			(*klpe_nf_ct_helper_log)(skb, ct, "cannot NAT SIP message");
			ret = NF_DROP;
		}
	}

	return ret;
}

extern int klpp_sip_help_tcp(struct sk_buff *skb, unsigned int protoff,
			struct nf_conn *ct, enum ip_conntrack_info ctinfo)
{
	struct tcphdr *th, _tcph;
	unsigned int dataoff, datalen;
	unsigned int matchoff, matchlen;
	unsigned int msglen, origlen;
	const char *dptr, *end;
	s16 diff, tdiff = 0;
	int ret = NF_ACCEPT;
	unsigned long clen;
	bool term;

	if (ctinfo != IP_CT_ESTABLISHED &&
	    ctinfo != IP_CT_ESTABLISHED_REPLY)
		return NF_ACCEPT;

	/* No Data ? */
	th = skb_header_pointer(skb, protoff, sizeof(_tcph), &_tcph);
	if (th == NULL)
		return NF_ACCEPT;
	dataoff = protoff + th->doff * 4;
	if (dataoff >= skb->len)
		return NF_ACCEPT;

	klpr_nf_ct_refresh(ct, skb, (*klpe_sip_timeout) * HZ);

	if (unlikely(skb_linearize(skb)))
		return NF_DROP;

	dptr = skb->data + dataoff;
	datalen = skb->len - dataoff;
	if (datalen < strlen("SIP/2.0 200"))
		return NF_ACCEPT;

	while (1) {
		if ((*klpe_ct_sip_get_header)(ct, dptr, 0, datalen,
				      SIP_HDR_CONTENT_LENGTH,
				      &matchoff, &matchlen) <= 0)
			break;

		clen = klpp_sip_strtouint(dptr + matchoff, datalen - matchoff, (char **)&end);
		if (dptr + matchoff == end)
			break;

		if (clen > datalen)
			break;

		term = false;
		for (; end + strlen("\r\n\r\n") <= dptr + datalen; end++) {
			if (end[0] == '\r' && end[1] == '\n' &&
			    end[2] == '\r' && end[3] == '\n') {
				term = true;
				break;
			}
		}
		if (!term)
			break;
		end += strlen("\r\n\r\n") + clen;

		msglen = origlen = end - dptr;
		if (msglen > datalen)
			return NF_ACCEPT;

		ret = klpp_process_sip_msg(skb, ct, protoff, dataoff,
				      &dptr, &msglen);
		/* process_sip_* functions report why this packet is dropped */
		if (ret != NF_ACCEPT)
			break;
		diff     = msglen - origlen;
		tdiff   += diff;

		dataoff += msglen;
		dptr    += msglen;
		datalen  = datalen + diff - msglen;
	}

	if (ret == NF_ACCEPT && ct->status & IPS_NAT_MASK) {
		const struct nf_nat_sip_hooks *hooks;

		hooks = rcu_dereference((*klpe_nf_nat_sip_hooks));
		if (hooks)
			hooks->seq_adjust(skb, protoff, tdiff);
	}

	return ret;
}


#include <linux/kernel.h>
#include <linux/module.h>
#include "../kallsyms_relocs.h"

#define LP_MODULE "nf_conntrack_sip"

static struct klp_kallsyms_reloc klp_funcs[] = {
	{ "__nf_ct_refresh_acct", (void *)&klpe___nf_ct_refresh_acct,
	  "nf_conntrack" },
	{ "nf_conntrack_expect_lock", (void *)&klpe_nf_conntrack_expect_lock,
	  "nf_conntrack" },
	{ "nf_ct_expect_alloc", (void *)&klpe_nf_ct_expect_alloc,
	  "nf_conntrack" },
	{ "nf_ct_expect_init", (void *)&klpe_nf_ct_expect_init,
	  "nf_conntrack" },
	{ "nf_ct_expect_put", (void *)&klpe_nf_ct_expect_put, "nf_conntrack" },
	{ "nf_ct_expect_related_report",
	  (void *)&klpe_nf_ct_expect_related_report, "nf_conntrack" },
	{ "nf_ct_helper_log", (void *)&klpe_nf_ct_helper_log, "nf_conntrack" },
	{ "ct_sip_get_header", (void *)&klpe_ct_sip_get_header,
	  "nf_conntrack_sip" },
	{ "ct_sip_get_sdp_header", (void *)&klpe_ct_sip_get_sdp_header,
	  "nf_conntrack_sip" },
	{ "ct_sip_hdrs", (void *)&klpe_ct_sip_hdrs, "nf_conntrack_sip" },
	{ "ct_sip_header_search", (void *)&klpe_ct_sip_header_search,
	  "nf_conntrack_sip" },
	{ "ct_sip_parse_transport", (void *)&klpe_ct_sip_parse_transport,
	  "nf_conntrack_sip" },
	{ "flush_expectations", (void *)&klpe_flush_expectations,
	  "nf_conntrack_sip" },
	{ "nf_nat_sip_hooks", (void *)&klpe_nf_nat_sip_hooks,
	  "nf_conntrack_sip" },
	{ "sdp_media_types", (void *)&klpe_sdp_media_types,
	  "nf_conntrack_sip" },
	{ "sdp_parse_addr", (void *)&klpe_sdp_parse_addr, "nf_conntrack_sip" },
	{ "set_expected_rtp_rtcp", (void *)&klpe_set_expected_rtp_rtcp,
	  "nf_conntrack_sip" },
	{ "sip_direct_signalling", (void *)&klpe_sip_direct_signalling,
	  "nf_conntrack_sip" },
	{ "sip_handlers", (void *)&klpe_sip_handlers, "nf_conntrack_sip" },
	{ "sip_parse_addr", (void *)&klpe_sip_parse_addr, "nf_conntrack_sip" },
	{ "sip_timeout", (void *)&klpe_sip_timeout, "nf_conntrack_sip" },
	{ "skp_epaddr_len", (void *)&klpe_skp_epaddr_len, "nf_conntrack_sip" },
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

int bsc1270383_net_netfilter_nf_conntrack_sip_init(void)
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

void bsc1270383_net_netfilter_nf_conntrack_sip_cleanup(void)
{
	unregister_module_notifier(&module_nb);
}
