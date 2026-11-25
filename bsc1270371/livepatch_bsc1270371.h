#ifndef _LIVEPATCH_BSC1270371_H
#define _LIVEPATCH_BSC1270371_H

#include <linux/types.h>

#if IS_ENABLED(CONFIG_BT_RFCOMM)

int livepatch_bsc1270371_init(void);
void livepatch_bsc1270371_cleanup(void);

#else /* !IS_ENABLED(CONFIG_BT_RFCOMM) */

static inline int livepatch_bsc1270371_init(void) { return 0; }
static inline void livepatch_bsc1270371_cleanup(void) {}


#endif /* IS_ENABLED(CONFIG_BT_RFCOMM) */

#endif /* _LIVEPATCH_BSC1270371_H */
