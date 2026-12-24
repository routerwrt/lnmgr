#include <stddef.h>

#include "actions.h"

#include "actions/actions_device.h"
#include "actions/actions_vlan.h"
#include "actions/actions_bridge.h"
#include "actions/actions_bridge_port.h"


/* src/actions/actions.c */

static const struct action_ops *all_actions[] = {
    &action_device_ops,
    &action_vlan_ops,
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
