#include <stddef.h>

#include "graph.h"
#include "actions/actions.h"

#include "kernel/kernel_link.h"
#include "kernel/kernel_bridge.h"


static action_result_t bridge_port_activate(struct node *n)
{
    struct node *br = n->topo.master;
    if (!br)
        return ACTION_FAIL;

    /* Bridge must be a bridge */
    if (!br->topo.is_bridge)
        return ACTION_FAIL;

    /* 1. Enslave port to bridge (idempotent) */
    if (kernel_bridge_add_port(br->id, n->id) < 0)
        return ACTION_FAIL;

    /* 2. Ensure port admin UP */
    if (kernel_link_set_up(n->id) < 0)
        return ACTION_FAIL;

    /* 3. Program VLANs (resolved intent) */
    for (struct l2_vlan *v = n->topo.vlans; v; v = v->next) {

        /* Skip inherited-only entries if you ever add that flag */
        /* if (v->inherited)
            continue; */

        if (kernel_bridge_vlan_add(
                br->id,
                n->id,
                v->vid,
                v->tagged,
                v->pvid) < 0)
            return ACTION_FAIL;
    }

    return ACTION_OK;
}

const struct action_ops action_bridge_port_ops = {
    .kind        = KIND_L2_BRIDGE_PORT,
    .materialize = NULL,
    .activate    = bridge_port_activate,
    .deactivate  = NULL,
};