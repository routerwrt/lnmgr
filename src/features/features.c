#include <stdint.h>
#include <stdlib.h>
#include "config.h"
#include <string.h>

#include "node.h"
#include "graph.h"
#include "config_helper.h"

#include "features/features.h"
#include "features/features_master.h"
#include "features/features_vlan.h"
#include "features/features_macipvlan.h"
#include "features/features_peer.h"
#include "features/features_tuntap.h"
#include "features/features_vpn.h"
#include "features/features_bridge.h"
#include "features/features_bond.h"
#include "features/features_batadv.h"
#include "features/features_vrf.h"
#include "features/features_tunnel.h"
#include "features/features_overlay.h"
#include "features/features_bridge_port.h"
#include "features/features_address.h"
#include "features/features_link_attrs.h"
#include "features/features_offload.h"
#include "features/features_can.h"
#include "features/features_route.h"


static const struct node_feature_ops *all_features[] = {
    &feature_master_ops,
    &feature_parent_ops,
    &feature_vlan_ops,
    &feature_macvlan_ops,
    &feature_ipvlan_ops,
    &feature_peer_ops,
    &feature_tuntap_ops,
    &feature_ovpn_ops,
    &feature_bridge_ops,
    &feature_bond_ops,
    &feature_batadv_ops,
    &feature_batadv_hardif_ops,
    &feature_vrf_ops,
    &feature_tunnel_ops,
    &feature_xfrm_ops,
    &feature_vxlan_ops,
    &feature_geneve_ops,
    &feature_bridge_port_ops,
    &feature_mtu_ops,
    &feature_link_address_ops,
    &feature_alias_ops,
    &feature_offload_ops,
    &feature_channels_ops,
    &feature_rings_ops,
    &feature_pause_ops,
    &feature_can_ops,
    &feature_address_ops,
    &feature_route_ops,
};


struct node_feature *
node_feature_find(struct node *n, node_feature_type_t type)
{
    for (struct node_feature *f = n->features; f; f = f->next) {
        if (f->type == type)
            return f;
    }
    return NULL;
}

const struct node_feature_ops *
node_feature_ops_lookup_type(node_feature_type_t type)
{
    for (size_t i = 0; i < ARRAY_SIZE(all_features); i++) {
        const struct node_feature_ops *ops = all_features[i];

        if (ops->type == type)
            return ops;
    }

    return NULL;
}

const struct node_feature_ops *
node_feature_ops_lookup_name(const char *name)
{
    if (!name)
        return NULL;

    for (size_t i = 0; i < ARRAY_SIZE(all_features); i++) {
        const struct node_feature_ops *ops = all_features[i];

        if (ops->name && strcmp(ops->name, name) == 0)
            return ops;
    }

    return NULL;
}
void node_features_free(struct node_feature *f)
{
    while (f) {
        struct node_feature *next = f->next;

        switch (f->type) {
        case FEAT_MASTER:
            free(((struct feat_master *)f)->master_id);
            break;
        case FEAT_PARENT:
            free(((struct feat_parent *)f)->parent_id);
            break;
        case FEAT_BRIDGE:
            free_l2_vlan_tmp(((struct feat_bridge *)f)->vlans);
            break;
        case FEAT_BRIDGE_PORT:
            free_l2_vlan_tmp(((struct feat_bridge_port *)f)->vlans);
            break;
        default:
            break;
        }
        free(f);
        f = next;
    }
}
