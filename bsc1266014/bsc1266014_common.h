#ifndef _BSC1266014_COMMON_H
#define _BSC1266014_COMMON_H

struct rt_mutex_base;
struct rt_mutex_waiter;
struct ww_acquire_ctx;

void klpp_remove_waiter(struct rt_mutex_base *lock,
			struct rt_mutex_waiter *waiter);

int klpp___rt_mutex_slowlock_locked(struct rt_mutex_base *lock,
				    struct ww_acquire_ctx *ww_ctx,
				    unsigned int state);

int klpp_rt_mutex_slowlock(struct rt_mutex_base *lock,
			   struct ww_acquire_ctx *ww_ctx,
			   unsigned int state);

#endif /* _BSC1266014_COMMON_H */
