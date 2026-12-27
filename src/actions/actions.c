#include <stddef.h>
#include <errno.h>
#include <string.h>

#include "actions.h"
#include "graph.h"
#include "features/features_address.h"
#include "features/features_link_attrs.h"
#include "features/features_offload.h"
#include "kernel/kernel_link.h"
#include "features/features_route.h"

#include "actions/actions_device.h"
#include "actions/actions_vlan.h"
#include "actions/actions_macipvlan.h"
#include "actions/actions_virtual.h"
#include "actions/actions_bridge.h"
#include "actions/actions_bond.h"
#include "actions/actions_batadv.h"
#include "actions/actions_vrf.h"
#include "actions/actions_tunnel.h"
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

action_result_t action_link_attrs_activate(struct node *n)
{
    const struct feat_mtu *mtu =
        (const struct feat_mtu *)node_feature_find(n, FEAT_MTU);
    const struct feat_link_address *address =
        (const struct feat_link_address *)node_feature_find(n, FEAT_LINK_ADDRESS);
    const struct feat_alias *alias =
        (const struct feat_alias *)node_feature_find(n, FEAT_ALIAS);
    if (!mtu && !address && !alias)
        return ACTION_OK;

    int index = kernel_link_get_ifindex(n->id);
    if (index <= 0)
        return action_result(n, index < 0 ? index : -ENODEV, "link_get", 0);

    struct link_attrs observed;
    int ret = kernel_link_get_attrs(index, &observed);
    if (ret < 0)
        return action_result(n, ret, "link_get", 0);

    /* A restart or identical REPLACE must not attempt a redundant MAC
     * change on an already-up device. Only touch configured differences. */
    if (mtu && mtu->mtu != observed.mtu) {
        ret = kernel_link_set_mtu(index, mtu->mtu);
        if (ret < 0)
            return action_result(n, ret, "link_set_mtu", 0);
    }
    if (address && (!observed.address_known ||
                    memcmp(address->address, observed.address, LINK_ADDRESS_SIZE))) {
        ret = kernel_link_set_address(index, address->address);
        if (ret < 0)
            return action_result(n, ret, "link_set_address", 0);
    }
    if (alias && strcmp(alias->alias, observed.alias)) {
        ret = kernel_link_set_alias(index, alias->alias);
        if (ret < 0)
            return action_result(n, ret, "link_set_alias", 0);
    }
    return ACTION_OK;
}

action_result_t action_ethtool_params_activate(struct node *n)
{
    static const char *const operations[ET_PARAMS_COUNT] = {
        [ET_PARAMS_CHANNELS] = "channels_set",
        [ET_PARAMS_RINGS] = "rings_set",
        [ET_PARAMS_PAUSE] = "pause_set",
    };
    for (unsigned kind = 0; kind < ET_PARAMS_COUNT; kind++) {
        const struct feat_ethtool_params *f = feature_ethtool_params_find(n, kind);
        if (f && action_result(n, kernel_ethtool_params_set(n->id, kind, &f->params),
                               operations[kind], 0) != ACTION_OK)
            return ACTION_FAIL;
    }
    return ACTION_OK;
}

action_result_t action_offload_activate(struct node *n)
{
    const struct feat_offload *f =
        (const struct feat_offload *)node_feature_find(n, FEAT_OFFLOAD);
    if (!f)
        return ACTION_OK;
    return action_result(n, kernel_ethtool_set(n->id, &f->attrs),
                         "offload_set", 0);
}

action_result_t action_addresses_activate(struct node *n)
{
    const struct feat_addresses *f =
        (const struct feat_addresses *)node_feature_find(n, FEAT_ADDRESSES);
    if (!f)
        return ACTION_OK;

    for (unsigned int i = 0; i < f->count; i++) {
        int ret = kernel_address_add(n->id, &f->addresses[i]);
        if (ret < 0) {
            n->action_address = &f->addresses[i];
            return action_result(n, ret, "address_add", 0);
        }
    }
    return ACTION_OK;
}

action_result_t action_routes_activate(struct node *n)
{
    const struct feat_routes *f =
        (const struct feat_routes *)node_feature_find(n, FEAT_ROUTES);
    if (!f)
        return ACTION_OK;

    for (unsigned int i = 0; i < f->count; i++) {
        int ret = kernel_route_add(n->id, &f->routes[i]);
        if (ret < 0) {
            n->action_route = &f->routes[i];
            return action_result(n, ret, "route_add", 0);
        }
    }
    return ACTION_OK;
}

/* src/actions/actions.c */

static const struct action_ops *all_actions[] = {
    &action_device_ops,
    &action_vlan_ops,
    &action_macvlan_ops,
    &action_ipvlan_ops,
    &action_dummy_ops,
    &action_tun_ops,
    &action_tap_ops,
    &action_ifb_ops,
    &action_wireguard_ops,
    &action_ovpn_ops,
    &action_veth_ops,
    &action_can_ops,
    &action_vcan_ops,
    &action_vxcan_ops,
    &action_bridge_ops,
    &action_bond_ops,
    &action_batadv_ops,
    &action_vrf_ops,
    &action_gre_ops,
    &action_gretap_ops,
    &action_ipip_ops,
    &action_sit_ops,
    &action_ip6gre_ops,
    &action_ip6gretap_ops,
    &action_ip6tnl_ops,
    &action_vti_ops,
    &action_vti6_ops,
    &action_xfrm_ops,
    &action_vxlan_ops,
    &action_geneve_ops,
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
