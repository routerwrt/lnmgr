#pragma once

#include <net/if.h>
#include "features/features.h"
#include "kernel/kernel_tunnel.h"

struct feat_tunnel {
    struct node_feature base;
    struct tunnel_attrs attrs;
    struct tunnel6_attrs ip6;
    int family;
    struct node *dev_node;
    char dev[IF_NAMESIZE];
    uint32_t fields;
};

extern const struct node_feature_ops feature_tunnel_ops;
bool feature_tunnel_kind(node_kind_t kind);
bool feature_tunnel6_kind(node_kind_t kind);
int feature_tunnel_validate_node(struct node *n);
void feature_tunnel_save(struct node *n, int fd);
