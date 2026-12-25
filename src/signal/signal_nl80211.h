#ifndef LNMGR_SIGNAL_NL80211_H
#define LNMGR_SIGNAL_NL80211_H

#include "graph.h"

/*
 * Observe AP mode for configured Wi-Fi bridge ports.
 * fd() subscribes to config events; sync() requests interface snapshots.
 * handle() drains notifications and async replies.
 */
int  signal_nl80211_fd(void);
int signal_nl80211_sync(struct graph *g);
bool signal_nl80211_invalidate(struct graph *g);
bool signal_nl80211_handle(struct graph *g);
void signal_nl80211_close(void);

#endif /* LNMGR_SIGNAL_NL80211_H */