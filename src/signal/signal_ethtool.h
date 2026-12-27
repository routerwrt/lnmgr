#pragma once
#include <stdbool.h>
#include <stdint.h>
struct graph;
struct nlmsghdr;

int signal_ethtool_fd(void);
void signal_ethtool_close(void);
void signal_ethtool_handle(struct graph *g);
int signal_ethtool_apply(struct graph *g, const struct nlmsghdr *nh,
                         uint16_t family);
void signal_ethtool_resync(struct graph *g);
bool signal_ethtool_refresh(struct graph *g);
bool signal_ethtool_clear(struct graph *g);
