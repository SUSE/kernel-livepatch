#ifndef _LIVEPATCH_BSC1264611_H
#define _LIVEPATCH_BSC1264611_H

#include <linux/types.h>

int livepatch_bsc1264611_init(void);
void livepatch_bsc1264611_cleanup(void);

int bsc1264611_net_ipv6_tcp_ipv6_init(void);
static inline void bsc1264611_net_ipv6_tcp_ipv6_cleanup(void) {}


#endif /* _LIVEPATCH_BSC1264611_H */
