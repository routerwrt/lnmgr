#pragma once

#include <stdbool.h>
#include "kernel/kernel_address.h"

struct graph;
struct node;
struct nlmsghdr;

struct observed_address {
    struct ip_address local;
    uint8_t scope;
    uint32_t flags;
    bool seen;
    struct observed_address *next;
};

/* Runtime facts only. Never copied to configuration or SAVE. */
bool signal_address_apply(struct graph *g, const struct nlmsghdr *nh);
bool signal_address_clear(struct node *n);
void signal_address_dump_begin(struct graph *g);
void signal_address_dump_end(struct graph *g, bool complete);
bool signal_address_ready(const struct node *n, int family);
/* Returns AF_UNSPEC for an ordinary, non-address signal name. */
int signal_address_family(const char *name);
