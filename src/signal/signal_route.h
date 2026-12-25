#pragma once

#include <stdbool.h>
#include "kernel/kernel_route.h"

struct graph;
struct node;
struct nlmsghdr;

/* Runtime route facts, not configured route intent. */
struct observed_route {
    struct ip_route route;
    uint32_t table;
    uint8_t proto, scope;
    bool has_src;
    uint8_t src[16];
    bool seen;
    struct observed_route *next;
};

bool signal_route_apply(struct graph *g, const struct nlmsghdr *nh, bool snapshot);
bool signal_route_clear(struct node *n);
void signal_route_dump_begin(struct graph *g);
bool signal_route_dump_end(struct graph *g, bool complete);
bool signal_route_default(const struct node *n, int family);
int signal_route_family(const char *name);
