#pragma once

#include "features/features.h"
#include "kernel/kernel_bond.h"

struct feat_bond {
    struct node_feature base;
    struct bond_attrs attrs;
};

extern const struct node_feature_ops feature_bond_ops;
void feature_bond_save(struct node *n, int fd);
