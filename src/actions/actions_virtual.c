#include <errno.h>

#include "graph.h"
#include "actions/actions_virtual.h"
#include "features/features_peer.h"
#include "features/features_tuntap.h"
#include "features/features_vpn.h"
#include "features/features_can.h"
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

static action_result_t wireguard_materialize(struct node *n)
{
    return action_result(n, kernel_wireguard_create(n->id), "wireguard_create", 0);
}

static action_result_t ovpn_materialize(struct node *n)
{
    const struct feat_ovpn *f =
        (const struct feat_ovpn *)node_feature_find(n, FEAT_OVPN);
    return action_result(n, kernel_ovpn_create(n->id, f ? f->mode : LNMGR_OVPN_P2P),
                         "ovpn_create", 0);
}

const struct action_ops action_wireguard_ops = {
    .kind = KIND_LINK_WIREGUARD, .materialize = wireguard_materialize,
    .activate = virtual_activate,
};
const struct action_ops action_ovpn_ops = {
    .kind = KIND_LINK_OVPN, .materialize = ovpn_materialize,
    .activate = virtual_activate,
};

action_result_t action_can_prepare(struct node *n)
{
    if (n->kind != KIND_LINK_CAN)
        return ACTION_OK;
    const struct feat_can *f = (const struct feat_can *)node_feature_find(n, FEAT_CAN);
    return action_result(n, kernel_can_configure(n->id, f ? &f->attrs : NULL),
                         "can_configure", 0);
}
static action_result_t vcan_materialize(struct node *n)
{
    return action_result(n, kernel_vcan_create(n->id), "vcan_create", 0);
}
static action_result_t vxcan_materialize(struct node *n)
{
    const struct feat_peer *f = (const struct feat_peer *)node_feature_find(n, FEAT_PEER);
    return action_result(n, f ? kernel_vxcan_create(n->id, f->name) : -EINVAL,
                         "vxcan_create", 0);
}
const struct action_ops action_can_ops = {
    .kind = KIND_LINK_CAN, .activate = virtual_activate,
};
const struct action_ops action_vcan_ops = {
    .kind = KIND_LINK_VCAN, .materialize = vcan_materialize, .activate = virtual_activate,
};
const struct action_ops action_vxcan_ops = {
    .kind = KIND_LINK_VXCAN, .materialize = vxcan_materialize, .activate = virtual_activate,
};
