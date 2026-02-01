#pragma once

#include <stdbool.h>

#include "features/features.h"   /* struct node_feature_ops */
#include "config.h"              /* struct l2_vlan_tmp */

/*
 * Bridge feature — CONFIG INTENT ONLY
 *
 * This struct MUST NOT contain runtime state.
 * Anything that survives resolve goes into node->topo.
 */
struct feat_bridge {
    struct node_feature base;

    bool vlan_filtering;            /* intent */
    struct l2_vlan_tmp *vlans;      /* intent only */
};

/* Export exactly one symbol */
extern const struct node_feature_ops feature_bridge_ops;