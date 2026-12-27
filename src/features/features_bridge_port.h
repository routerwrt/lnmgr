#pragma once

#include "features/features.h"
#include "kernel/kernel_bridge.h"

struct feat_bridge_port {
    struct node_feature base;
    struct bridge_params params;

    /* per-port membership within the master bridge */
    struct l2_vlan_tmp *vlans;      /* tagged/untagged/pvid per VID */
};

/* Export exactly ONE symbol */
extern const struct node_feature_ops feature_bridge_port_ops;