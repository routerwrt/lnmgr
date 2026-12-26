#include <errno.h>
#include "graph.h"
#include "actions/actions_macipvlan.h"
#include "features/features_macipvlan.h"
#include "kernel/kernel_link.h"

static action_result_t materialize(struct node *n)
{
    bool ipvlan = n->kind == KIND_LINK_IPVLAN;
    struct macipvlan_attrs attrs;
    feature_macipvlan_attrs(n, &attrs);
    int ret = n->topo.parent ?
        kernel_macipvlan_create(n->id, n->topo.parent->id, ipvlan, &attrs) : -EINVAL;
    return action_result(n, ret, ipvlan ? "ipvlan_create" : "macvlan_create", 0);
}

static action_result_t activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

const struct action_ops action_macvlan_ops = {
    .kind = KIND_LINK_MACVLAN, .materialize = materialize, .activate = activate,
};
const struct action_ops action_ipvlan_ops = {
    .kind = KIND_LINK_IPVLAN, .materialize = materialize, .activate = activate,
};
