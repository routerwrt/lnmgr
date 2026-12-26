#pragma once

#include <stdbool.h>
#include <stdint.h>

struct graph;
struct node;
struct vrf_link_info;

/* Only VRF devices are cached, including those outside the graph. */
struct observed_vrf {
    uint32_t ifindex, table;
    bool seen;
    struct observed_vrf *next;
};

void signal_vrf_clear(struct graph *g);
void signal_vrf_dump_begin(struct graph *g);
void signal_vrf_dump_end(struct graph *g, bool complete);
void signal_vrf_invalidate(struct graph *g);
bool signal_vrf_apply(struct graph *g, uint32_t index,
                      const struct vrf_link_info *info);
bool signal_vrf_member(struct graph *g, struct node *n, bool self, bool hint);
bool signal_vrf_absent(struct node *n);
