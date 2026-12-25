#include <stddef.h>

#include "actions.h"
#include "graph.h"

#include "actions/actions_device.h"
#include "actions/actions_vlan.h"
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
