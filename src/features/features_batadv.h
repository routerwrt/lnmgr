#pragma once
#include <stdio.h>
#include "features/features.h"
#include "kernel/kernel_batadv.h"

struct feat_batadv {
    struct node_feature base;
    struct batadv_attrs attrs;
};
extern const struct node_feature_ops feature_batadv_ops;
extern const struct node_feature_ops feature_batadv_hardif_ops;
const char *batadv_option_name(unsigned i);
bool batadv_option_boolean(unsigned i);
int feature_batadv_validate_node(struct node *n);
void feature_batadv_save(struct node *n, FILE *out);
