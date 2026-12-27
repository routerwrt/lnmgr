#include <errno.h>
#include <stddef.h>
#include <stdio.h>

#include "graph.h"
#include "actions/actions.h"

#include "kernel/kernel_link.h"
#include "kernel/kernel_bridge.h"
#include "features/features_bridge.h"

static action_result_t
bridge_materialize(struct node *n)
{
    DPRINTF("bridge %s materialized call: topo %d\n", n->id, n->topo.is_bridge);

    /* Sanity: only real bridges */
    if (!n->topo.is_bridge)
        return ACTION_OK;

    /* Idempotent: create if missing */
    const struct feat_bridge *f = (const struct feat_bridge *)node_feature_find(n, FEAT_BRIDGE);
    int ret = f && (f->params.mask & (1u << BR_PARAM_PVID)) ?
        kernel_bridge_create_pvid(n->id, n->topo.vlan_filtering,
                                  f->params.value[BR_PARAM_PVID]) :
        kernel_bridge_create(n->id, n->topo.vlan_filtering);
    return action_result(n, ret, "bridge_create", 0);
}

static action_result_t
bridge_activate(struct node *n)
{
    if (!n->topo.is_bridge)
        return ACTION_OK;

    if (!kernel_link_exists(n->id)) {
        DPRINTF("bridge %s not materialized yet\n", n->id);
        return action_result(n, -ENODEV, "link_up", 0);
    }
    const struct feat_bridge *f = (const struct feat_bridge *)node_feature_find(n, FEAT_BRIDGE);
    if (f && f->params.mask) {
        int ret = kernel_bridge_params_set(n->id, BR_PARAMS_BRIDGE, &f->params);
        if (ret < 0)
            return action_result(n, ret, "bridge_set", 0);
    }
    /* Bridge-local (self) membership, before bringing the bridge up. */
    for (struct l2_vlan *v = n->topo.vlans; v; v = v->next) {
        int ret = kernel_bridge_vlan_add(n->id, v->vid, v->untagged,
                                         v->pvid, true);
        if (ret < 0)
            return action_result(n, ret, "vlan_add", v->vid);
    }

    /* Admin UP */
    return action_result(n, kernel_link_set_updown(n->id, true),
                         "link_up", 0);
}

const struct action_ops action_bridge_ops = {
    .kind        = KIND_L2_BRIDGE,
    .materialize = bridge_materialize,
    .activate    = bridge_activate,
    .deactivate  = NULL,
};