#include <stddef.h>
#include <stdio.h>

#include "graph.h"
#include "actions/actions.h"

#include "kernel/kernel_link.h"
#include "kernel/kernel_bridge.h"

static action_result_t
bridge_materialize(struct node *n)
{
    DPRINTF("bridge %s materialized call: topo %d\n", n->id, n->topo.is_bridge);

    /* Sanity: only real bridges */
    if (!n->topo.is_bridge)
        return ACTION_OK;

    /* Idempotent: create if missing */
    if (kernel_bridge_create(n->id, n->topo.vlan_filtering) < 0)
        return ACTION_FAIL;

    return ACTION_OK;
}

static action_result_t
bridge_activate(struct node *n)
{
    if (!n->topo.is_bridge)
        return ACTION_OK;

    if (!kernel_link_exists(n->id)) {
        DPRINTF("bridge %s not materialized yet\n", n->id);
        return ACTION_FAIL;
    }
    /* Bridge-local (self) membership, before bringing the bridge up. */
    for (struct l2_vlan *v = n->topo.vlans; v; v = v->next) {
        if (kernel_bridge_vlan_add(n->id, v->vid, v->untagged,
                                   v->pvid, true) < 0)
            return ACTION_FAIL;
    }

    /* Admin UP */
    if (kernel_link_set_updown(n->id, true) < 0)
        return ACTION_FAIL;

    return ACTION_OK;
}

const struct action_ops action_bridge_ops = {
    .kind        = KIND_L2_BRIDGE,
    .materialize = bridge_materialize,
    .activate    = bridge_activate,
    .deactivate  = NULL,
};