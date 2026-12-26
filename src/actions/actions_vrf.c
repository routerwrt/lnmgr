#include <errno.h>

#include "graph.h"
#include "actions/actions_vrf.h"
#include "features/features_vrf.h"
#include "kernel/kernel_vrf.h"
#include "kernel/kernel_link.h"

static action_result_t vrf_materialize(struct node *n)
{
    const struct feat_vrf *f =
        (const struct feat_vrf *)node_feature_find(n, FEAT_VRF);
    return action_result(n, f ? kernel_vrf_create(n->id, f->table) : -EINVAL,
                         "vrf_create", 0);
}

static action_result_t vrf_activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

/* Compose L3 attachment with the device's ordinary activation, rather
 * than replacing its action (a bridge still needs its self VLANs). */
action_result_t action_vrf_attach(struct node *n)
{
    struct node *master = n->topo.master;
    if (!master || master->kind != KIND_L3_VRF)
        return ACTION_OK;
    const struct feat_vrf *f =
        (const struct feat_vrf *)node_feature_find(master, FEAT_VRF);
    return action_result(n, f ? kernel_vrf_add_port(master->id, f->table, n->id) :
                                -EINVAL, "vrf_add_port", 0);
}

const struct action_ops action_vrf_ops = {
    .kind = KIND_L3_VRF,
    .materialize = vrf_materialize,
    .activate = vrf_activate,
};
