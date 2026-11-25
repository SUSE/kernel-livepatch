#ifndef _LIVEPATCH_BSC1274015_H
#define _LIVEPATCH_BSC1274015_H

#include <linux/types.h>

static inline int livepatch_bsc1274015_init(void) { return 0; }
static inline void livepatch_bsc1274015_cleanup(void) {}

struct fib_config;
struct fib_table;
struct net;
struct netlink_ext_ack;

int klpp_fib_table_insert(struct net *net, struct fib_table *tb, struct fib_config *cfg, struct netlink_ext_ack *extack);

#endif /* _LIVEPATCH_BSC1274015_H */
