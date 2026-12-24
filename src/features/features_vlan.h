#pragma once

#include "features/features.h"

struct feat_parent {
    struct node_feature base;
    char *parent_id;
    struct node *parent;
};

struct feat_vlan {
    struct node_feature base;
    uint16_t vid;
};

extern const struct node_feature_ops feature_parent_ops;
extern const struct node_feature_ops feature_vlan_ops;
