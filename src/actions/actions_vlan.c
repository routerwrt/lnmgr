#include "graph.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_vlan.h"
#include "actions/actions_vlan.h"

static action_result_t vlan_materialize(struct node *n)
{
    if (!n->topo.parent)
        return ACTION_FAIL;

    return kernel_vlan_create(n->id, n->topo.parent->id, n->topo.vid) < 0
           ? ACTION_FAIL : ACTION_OK;
}

static action_result_t vlan_activate(struct node *n)
{
    return kernel_link_set_up(n->id) < 0 ? ACTION_FAIL : ACTION_OK;
}

static void vlan_deactivate(struct node *n)
{
    kernel_link_set_down(n->id);
}

const struct action_ops action_vlan_ops = {
    .kind = KIND_LINK_VLAN,
    .materialize = vlan_materialize,
    .activate = vlan_activate,
    .deactivate = vlan_deactivate,
};
