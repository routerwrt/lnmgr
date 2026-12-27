#ifndef LNMGR_SIGNAL_NETLINK_H
#define LNMGR_SIGNAL_NETLINK_H

#include "graph.h"

/*
 * Netlink (RTM_NEWLINK) signal producer
 *
 * Produces graph signals:
 *   - "carrier"  (IFF_LOWER_UP)
 *
 * Lifecycle:
 *   - signal_netlink_fd() opens socket and performs initial dump
 *   - signal_netlink_handle() processes readable events
 *   - signal_netlink_close() releases resources
 */

/* Returns netlink fd, opening and syncing on first call */
int  signal_netlink_fd(void);

int signal_netlink_sync(struct graph *g);
void signal_netlink_invalidate(struct graph *g);

/* Linux inet6_dev.if_flags bits exported in IFLA_INET6_FLAGS.
 * These are kernel ABI values, not the on-wire RA flag positions. */
#define LNMGR_RA_MANAGED 0x40
#define LNMGR_RA_OTHER   0x80
int signal_ra_flag(const struct node *n, unsigned int flag);

/* Shared parser for link and address observations. */
struct nlmsghdr;
bool signal_netlink_apply(struct graph *g, const struct nlmsghdr *nh);

/* Handle readable netlink events */
bool signal_netlink_handle(struct graph *g, bool *link_activity);

/* Close netlink socket */
void signal_netlink_close(void);

#endif /* LNMGR_SIGNAL_NETLINK_H */