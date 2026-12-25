#include <errno.h>

#include "graph.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_vlan.h"
#include "actions/actions_vlan.h"

static action_result_t vlan_materialize(struct node *n)
{
    if (!n->topo.parent)
        return action_result(n, -EINVAL, "vlan_create", n->topo.vid);

    return action_result(n, kernel_vlan_create(n->id, n->topo.parent->id,
                                              n->topo.vid),
                         "vlan_create", n->topo.vid);
}

static action_result_t vlan_activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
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
