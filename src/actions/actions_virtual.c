#include <errno.h>

#include "graph.h"
#include "actions/actions_virtual.h"
#include "features/features_peer.h"
#include "features/features_tuntap.h"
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


static action_result_t tuntap_materialize(struct node *n)
{
    const struct feat_tuntap *f =
        (const struct feat_tuntap *)node_feature_find(n, FEAT_TUNTAP);
    const struct tuntap_attrs defaults = {0};
    return action_result(n, kernel_tuntap_create(n->id, n->kind == KIND_LINK_TAP,
                           f ? &f->attrs : &defaults), "tuntap_create", 0);
}

static action_result_t ifb_materialize(struct node *n)
{
    return action_result(n, kernel_ifb_create(n->id), "ifb_create", 0);
}

const struct action_ops action_tun_ops = {
    .kind = KIND_LINK_TUN, .materialize = tuntap_materialize, .activate = virtual_activate,
};
const struct action_ops action_tap_ops = {
    .kind = KIND_LINK_TAP, .materialize = tuntap_materialize, .activate = virtual_activate,
};
const struct action_ops action_ifb_ops = {
    .kind = KIND_LINK_IFB, .materialize = ifb_materialize, .activate = virtual_activate,
};
