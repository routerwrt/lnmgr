#pragma once

#include "features/features.h"

struct feat_bridge_port {
    struct node_feature base;

    /* per-port membership within the master bridge */
    struct l2_vlan_tmp *vlans;      /* tagged/untagged/pvid per VID */
};

/* Export exactly ONE symbol */
extern const struct node_feature_ops feature_bridge_port_ops;