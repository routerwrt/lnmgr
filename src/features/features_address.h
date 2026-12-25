#pragma once

#include "features/features.h"
#include "kernel/kernel_address.h"

struct feat_addresses {
    struct node_feature base;
    unsigned int count;
    struct ip_address addresses[];
};

extern const struct node_feature_ops feature_address_ops;
