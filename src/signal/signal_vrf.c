#include <stdlib.h>
#include <linux/rtnetlink.h>

#include "graph.h"
#include "kernel/kernel_vrf.h"
#include "signal_route.h"
#include "signal_vrf.h"

static struct observed_vrf *find(const struct graph *g, uint32_t index)
{
    for (struct observed_vrf *v = g->observed_vrfs; v; v = v->next)
        if (v->ifindex == index)
            return v;
    return NULL;
}

/* Resolve direct L3 attachment, not the configured master, nor the
 * master of a bridge port/bond slave or a VLAN's lower link. */
static bool resolve(struct graph *g, struct node *n)
{
    if (!n->kernel_present)
        return signal_vrf_absent(n);
    if (!n->link_known)
        return false;
    const struct observed_vrf *v = find(g, n->kernel_ifindex);
    if (!v && n->kernel_master_ifindex)
        v = find(g, n->kernel_master_ifindex);
    if (v) {
        if (v->ifindex == n->kernel_master_ifindex)
            n->vrf_member_hint = true;
        return signal_route_set_vrf(n, v->ifindex, v->table, !v->table);
    }
    if (n->vrf_self_hint)
        return signal_route_set_vrf(n, n->kernel_ifindex, 0, true);
    if (n->vrf_member_hint && n->kernel_master_ifindex)
        return signal_route_set_vrf(n, n->kernel_master_ifindex, 0, true);
    if (n->kernel_master_ifindex && !g->vrf_cache_complete)
        return signal_route_set_vrf(n, 0, 0, true);
    return signal_route_set_vrf(n, 0, 0, false);
}

bool signal_vrf_member(struct graph *g, struct node *n, bool self, bool hint)
{
    n->vrf_self_hint = self;
    n->vrf_member_hint = hint;
    return resolve(g, n);
}

bool signal_vrf_absent(struct node *n)
{
    n->vrf_member_hint = n->vrf_self_hint = false;
    return signal_route_set_vrf(n, 0, 0, false);
}

bool signal_vrf_apply(struct graph *g, uint32_t index,
                      const struct vrf_link_info *info)
{
    struct observed_vrf **pp = &g->observed_vrfs;
    while (*pp && (*pp)->ifindex != index)
        pp = &(*pp)->next;
    struct observed_vrf *v = *pp;
    bool changed = false;
    if (info && info->is_vrf) {
        if (!v) {
            v = calloc(1, sizeof(*v));
            if (!v) {
                /* Do not infer the main table from an incomplete cache. */
                g->vrf_cache_complete = false;
                g->vrf_cache_incomplete = true;
                for (struct node *n = g->nodes; n; n = n->next)
                    if (n->kernel_ifindex == index || n->kernel_master_ifindex == index)
                        changed |= signal_route_set_vrf(n, index, 0, true);
                return changed;
            }
            v->ifindex = index;
            *pp = v;
        }
        v->table = info->table;
        v->seen = true;
    } else if (v) {
        *pp = v->next;
        free(v);
    } else {
        return false;
    }
    for (struct node *n = g->nodes; n; n = n->next)
        if (n->kernel_ifindex == index || n->kernel_master_ifindex == index)
            changed |= resolve(g, n);
    return changed;
}

void signal_vrf_clear(struct graph *g)
{
    while (g->observed_vrfs) {
        struct observed_vrf *v = g->observed_vrfs;
        g->observed_vrfs = v->next;
        free(v);
    }
    g->vrf_cache_complete = false;
}

void signal_vrf_dump_begin(struct graph *g)
{
    g->vrf_cache_incomplete = false;
    for (struct observed_vrf *v = g->observed_vrfs; v; v = v->next)
        v->seen = false;
}

void signal_vrf_dump_end(struct graph *g, bool complete)
{
    if (!complete) {
        signal_vrf_invalidate(g);
        return;
    }
    struct observed_vrf **pp = &g->observed_vrfs;
    while (*pp) {
        struct observed_vrf *v = *pp;
        if (!v->seen) {
            *pp = v->next;
            free(v);
        } else {
            pp = &v->next;
        }
    }
    g->vrf_cache_complete = !g->vrf_cache_incomplete;
    for (struct node *n = g->nodes; n; n = n->next)
        resolve(g, n);
}

void signal_vrf_invalidate(struct graph *g)
{
    signal_vrf_clear(g);
    for (struct node *n = g->nodes; n; n = n->next)
        if (n->kernel_present)
            signal_route_set_vrf(n, n->vrf_ifindex, 0, true);
}
