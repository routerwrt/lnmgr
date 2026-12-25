#pragma once

#include "features/features.h"
#include "kernel/kernel_route.h"

struct feat_routes {
    struct node_feature base;
    unsigned int count;
    struct ip_route routes[];
};

extern const struct node_feature_ops feature_route_ops;
