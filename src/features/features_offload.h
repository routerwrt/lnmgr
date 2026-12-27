#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_ethtool.h"

struct feat_offload {
    struct node_feature base;
    struct offload_attrs attrs;
};

extern const struct node_feature_ops feature_offload_ops;
void feature_offload_save(struct node *n, FILE *out);
