#ifndef LNMGR_SIGNAL_NL80211_H
#define LNMGR_SIGNAL_NL80211_H

#include "graph.h"

/*
 * Observe AP mode for bridge ports and STA state for configured Wi-Fi.
 * fd() subscribes to config/mlme; sync() requests interface snapshots.
 * handle() drains notifications and async replies.
 */
#define WIFI_STA_SIGNAL_COUNT 4
extern const char *const wifi_sta_signals[WIFI_STA_SIGNAL_COUNT];
bool signal_nl80211_is_sta_signal(const char *name);
bool signal_nl80211_clear_sta(struct node *n);
bool signal_nl80211_link_down(struct graph *g, struct node *n);
int  signal_nl80211_fd(void);
int signal_nl80211_sync(struct graph *g);
bool signal_nl80211_invalidate(struct graph *g);
bool signal_nl80211_handle(struct graph *g);
void signal_nl80211_close(void);

#endif /* LNMGR_SIGNAL_NL80211_H */