#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <linux/netlink.h>

struct graph;
int signal_batadv_fd(struct graph *g);
void signal_batadv_close(void);
void signal_batadv_resync(struct graph *g);
int signal_batadv_apply(struct graph *g, const struct nlmsghdr *nh, uint16_t family);
void signal_batadv_handle(struct graph *g);
bool signal_batadv_refresh(struct graph *g);
