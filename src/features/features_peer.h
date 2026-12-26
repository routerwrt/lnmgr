#pragma once

#include <net/if.h>
#include "features/features.h"

struct feat_peer {
    struct node_feature base;
    char name[IF_NAMESIZE];
};

extern const struct node_feature_ops feature_peer_ops;
int feature_peer_validate_node(struct graph *g, struct node *n);
