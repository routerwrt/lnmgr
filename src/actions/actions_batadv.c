#include "graph.h"
#include "actions/actions_batadv.h"
#include "features/features_batadv.h"
#include "kernel/kernel_link.h"

static action_result_t mesh_materialize(struct node *n)
{
    const struct feat_batadv *f =
        (const struct feat_batadv *)node_feature_find(n, FEAT_BATADV);
    return action_result(n, kernel_batadv_create(n->id, f ? &f->attrs : NULL),
                         "batadv_create", 0);
}

static action_result_t mesh_up(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

static action_result_t hardif_up(struct node *n)
{
    const struct feat_batadv *f =
        (const struct feat_batadv *)node_feature_find(n, FEAT_BATADV_HARDIF);
    int ret = kernel_batadv_attach(n->topo.master->id, n->id,
                                   f ? &f->attrs : NULL);
    if (ret)
        return action_result(n, ret, "batadv_add_hardif", 0);
    return mesh_up(n);
}

const struct action_ops action_batadv_ops = {
    .kind = KIND_L2_BATADV,
    .materialize = mesh_materialize,
    .activate = mesh_up,
};
const struct action_ops action_batadv_hardif_ops = {
    .kind = KIND_L2_BATADV,
    .activate = hardif_up,
};
