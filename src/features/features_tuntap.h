#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_tuntap.h"

struct feat_tuntap {
    struct node_feature base;
    struct tuntap_attrs attrs;
};

extern const struct node_feature_ops feature_tuntap_ops;
int feature_tuntap_validate_node(struct node *n);
void feature_tuntap_save(struct node *n, FILE *out);
