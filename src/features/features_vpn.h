#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_virtual.h"

struct feat_ovpn {
    struct node_feature base;
    enum lnmgr_ovpn_mode mode;
};

extern const struct node_feature_ops feature_ovpn_ops;
bool feature_vpn_kind(node_kind_t kind);
int feature_vpn_validate_node(struct node *n);
void feature_ovpn_save(struct node *n, FILE *out);
