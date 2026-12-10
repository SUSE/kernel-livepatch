#ifndef _LIVEPATCH_BSC1270383_H
#define _LIVEPATCH_BSC1270383_H

#include <linux/types.h>

int livepatch_bsc1270383_init(void);
void livepatch_bsc1270383_cleanup(void);

int bsc1270383_net_netfilter_nf_conntrack_sip_init(void);
void bsc1270383_net_netfilter_nf_conntrack_sip_cleanup(void);

int bsc1270383_net_netfilter_nf_nat_sip_init(void);
void bsc1270383_net_netfilter_nf_nat_sip_cleanup(void);


#endif /* _LIVEPATCH_BSC1270383_H */
