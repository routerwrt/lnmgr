#pragma once
#include <stdio.h>

#include "features/features.h"
#include "kernel/kernel_macipvlan.h"

struct feat_macipvlan {
    struct node_feature base;
    struct macipvlan_attrs attrs;
};

extern const struct node_feature_ops feature_macvlan_ops;
extern const struct node_feature_ops feature_ipvlan_ops;

const char *macipvlan_mode_name(bool ipvlan, uint32_t value);
const char *ipvlan_flag_name(uint16_t value);

bool feature_macipvlan_kind(node_kind_t kind);
int feature_macipvlan_validate_node(struct graph *g, struct node *n);
void feature_macipvlan_save(struct node *n, FILE *out);
void feature_macipvlan_attrs(struct node *n, struct macipvlan_attrs *attrs);
