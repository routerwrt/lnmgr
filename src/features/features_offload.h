#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_ethtool.h"

struct feat_offload {
    struct node_feature base;
    struct offload_attrs attrs;
};

struct feat_ethtool_params {
    struct node_feature base;
    struct ethtool_params params;
};

extern const struct node_feature_ops feature_channels_ops;
extern const struct node_feature_ops feature_rings_ops;
extern const struct node_feature_ops feature_pause_ops;
const struct feat_ethtool_params *feature_ethtool_params_find(
    struct node *n, enum ethtool_param_kind kind);
bool feature_ethtool_params_present(struct node *n);
void feature_ethtool_params_save(struct node *n, FILE *out);

extern const struct node_feature_ops feature_offload_ops;
void feature_offload_save(struct node *n, FILE *out);
