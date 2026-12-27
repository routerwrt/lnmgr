#pragma once
#include <stdio.h>
#include <net/if.h>
#include "features/features.h"
#include "kernel/kernel_tunnel.h"

struct feat_overlay {
    struct node_feature base;
    struct overlay_attrs attrs;
    struct node *dev_node;
    char dev[IF_NAMESIZE];
};

extern const struct node_feature_ops feature_vxlan_ops, feature_geneve_ops;
bool feature_overlay_kind(node_kind_t kind);
const struct feat_overlay *feature_overlay_find(struct node *n);
int feature_overlay_validate_node(struct node *n);
void feature_overlay_save(struct node *n, FILE *out);

const char *feature_overlay_field_name(unsigned int field);
const char *feature_overlay_df_name(uint32_t value);
