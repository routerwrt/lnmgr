#pragma once
#include <stdio.h>
#include "features/features.h"
#include "kernel/kernel_can.h"

struct feat_can {
    struct node_feature base;
    struct can_attrs attrs;
};
extern const struct node_feature_ops feature_can_ops;
bool feature_can_kind(node_kind_t kind);
int feature_can_validate_node(struct node *n);
void feature_can_save(struct node *n, FILE *out);
