#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_link_attrs.h"

struct feat_mtu {
    struct node_feature base;
    uint32_t mtu;
};

struct feat_link_address {
    struct node_feature base;
    uint8_t address[LINK_ADDRESS_SIZE];
};

struct feat_alias {
    struct node_feature base;
    char alias[];
};

extern const struct node_feature_ops feature_mtu_ops;
extern const struct node_feature_ops feature_link_address_ops;
extern const struct node_feature_ops feature_alias_ops;

bool feature_link_attrs_present(struct node *n);
void feature_link_attrs_save(struct node *n, FILE *out);
