#include <errno.h>

#include "graph.h"
#include "actions/actions_virtual.h"
#include "features/features_peer.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_virtual.h"

static action_result_t dummy_materialize(struct node *n)
{
    return action_result(n, kernel_dummy_create(n->id), "dummy_create", 0);
}

static action_result_t veth_materialize(struct node *n)
{
    const struct feat_peer *f =
        (const struct feat_peer *)node_feature_find(n, FEAT_PEER);
    return action_result(n, f ? kernel_veth_create(n->id, f->name) : -EINVAL,
                         "veth_create", 0);
}

static action_result_t virtual_activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

const struct action_ops action_dummy_ops = {
    .kind = KIND_LINK_DUMMY,
    .materialize = dummy_materialize,
    .activate = virtual_activate,
};

const struct action_ops action_veth_ops = {
    .kind = KIND_LINK_VETH,
    .materialize = veth_materialize,
    .activate = virtual_activate,
};
