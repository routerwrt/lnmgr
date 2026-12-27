#pragma once
#include <stdio.h>

#include "features/features.h"

struct feat_vrf {
    struct node_feature base;
    uint32_t table;
};

extern const struct node_feature_ops feature_vrf_ops;
void feature_vrf_save(struct node *n, FILE *out);
