#include <stddef.h>

#include "actions.h"
#include "graph.h"
#include "features/features_address.h"
#include "features/features_route.h"

#include "actions/actions_device.h"
#include "actions/actions_vlan.h"
#include "actions/actions_virtual.h"
#include "actions/actions_bridge.h"
#include "actions/actions_bridge_port.h"


action_result_t action_result(struct node *n, int ret,
                             const char *operation, uint16_t vid)
{
    if (ret >= 0)
        return ACTION_OK;

    n->action_errno = -ret;
    n->action_operation = operation;
    n->action_vid = vid;
    return ACTION_FAIL;
}

action_result_t action_addresses_activate(struct node *n)
{
    const struct feat_addresses *f =
        (const struct feat_addresses *)node_feature_find(n, FEAT_ADDRESSES);
    if (!f)
        return ACTION_OK;

    for (unsigned int i = 0; i < f->count; i++) {
        int ret = kernel_address_add(n->id, &f->addresses[i]);
        if (ret < 0) {
            n->action_address = &f->addresses[i];
            return action_result(n, ret, "address_add", 0);
        }
    }
    return ACTION_OK;
}

action_result_t action_routes_activate(struct node *n)
{
    const struct feat_routes *f =
        (const struct feat_routes *)node_feature_find(n, FEAT_ROUTES);
    if (!f)
        return ACTION_OK;

    for (unsigned int i = 0; i < f->count; i++) {
        int ret = kernel_route_add(n->id, &f->routes[i]);
        if (ret < 0) {
            n->action_route = &f->routes[i];
            return action_result(n, ret, "route_add", 0);
        }
    }
    return ACTION_OK;
}

/* src/actions/actions.c */

static const struct action_ops *all_actions[] = {
    &action_device_ops,
    &action_vlan_ops,
    &action_dummy_ops,
    &action_veth_ops,
    &action_bridge_ops,
    &action_bridge_port_ops,
    /* future */
};

const struct action_ops *
action_ops_for_kind(node_kind_t kind)
{
    if (kind == KIND_LINK_LOOPBACK)
        return &action_device_ops;

    for (size_t i = 0; i < ARRAY_SIZE(all_actions); i++) {
        if (all_actions[i]->kind == kind)
            return all_actions[i];
    }

    return NULL;
}
