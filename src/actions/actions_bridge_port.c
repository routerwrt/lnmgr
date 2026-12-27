#include <errno.h>
#include <stddef.h>

#include "graph.h"
#include "actions/actions.h"

#include "kernel/kernel_link.h"
#include "kernel/kernel_bridge.h"
#include "features/features_bridge_port.h"


static action_result_t bridge_port_activate(struct node *n)
{
    struct node *br = n->topo.master;
    if (!br || !br->topo.is_bridge)
        return action_result(n, -EINVAL, "bridge_add_port", 0);

    /* 1. Enslave port to bridge (idempotent) */
    int ret = kernel_bridge_add_port(br->id, n->id);
    if (ret < 0)
        return action_result(n, ret, "bridge_add_port", 0);

    const struct feat_bridge_port *f =
        (const struct feat_bridge_port *)node_feature_find(n, FEAT_BRIDGE_PORT);
    if (f && f->params.mask) {
        ret = kernel_bridge_params_set(n->id, BR_PARAMS_PORT, &f->params);
        if (ret < 0)
            return action_result(n, ret, "bridge_port_set", 0);
    }

    /* 2. Program explicit membership before bringing the port up. */
    for (struct l2_vlan *v = n->topo.vlans; v; v = v->next) {
        ret = kernel_bridge_vlan_add(n->id, v->vid, v->untagged,
                                     v->pvid, false);
        if (ret < 0)
            return action_result(n, ret, "vlan_add", v->vid);
    }

    /* hostapd owns administrative state for AP interfaces. */
    if (n->kind == KIND_LINK_WIFI)
        return ACTION_OK;

    /* 3. Ensure port admin UP */
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

const struct action_ops action_bridge_port_ops = {
    .kind        = KIND_L2_BRIDGE_PORT,
    .materialize = NULL,
    .activate    = bridge_port_activate,
    .deactivate  = NULL,
};