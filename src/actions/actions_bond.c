#include <errno.h>
#include <stddef.h>

#include "graph.h"
#include "actions/actions_bond.h"
#include "features/features_bond.h"
#include "kernel/kernel_link.h"

static action_result_t bond_materialize(struct node *n)
{
    const struct feat_bond *f =
        (const struct feat_bond *)node_feature_find(n, FEAT_BOND);
    return action_result(n, kernel_bond_create(n->id, f ? &f->attrs : NULL),
                         "bond_create", 0);
}

static action_result_t bond_activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

static action_result_t bond_port_activate(struct node *n)
{
    struct node *bond = n->topo.master;
    if (!bond || bond->kind != KIND_L2_BOND)
        return action_result(n, -EINVAL, "bond_add_port", 0);
    int ret = kernel_bond_add_port(bond->id, n->id);
    if (ret < 0)
        return action_result(n, ret, "bond_add_port", 0);
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

const struct action_ops action_bond_ops = {
    .kind = KIND_L2_BOND,
    .materialize = bond_materialize,
    .activate = bond_activate,
};

/* Selected by topology, not a configurable node kind. */
const struct action_ops action_bond_port_ops = {
    .kind = KIND_L2_BOND,
    .activate = bond_port_activate,
};
