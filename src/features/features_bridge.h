#pragma once

#include <stdbool.h>
#include <stdio.h>
#include "kernel/kernel_bridge.h"

#include "features/features.h"   /* struct node_feature_ops */
#include "config_helper.h"
#include "config.h"              /* struct l2_vlan_tmp */

/*
 * Bridge feature — CONFIG INTENT ONLY
 *
 * This struct MUST NOT contain runtime state.
 * Scalar parameters remain intent; topology and VLANs are resolved separately.
 */
struct feat_bridge {
    struct node_feature base;

    struct bridge_params params;
    bool have_filtering;
    bool vlan_filtering;            /* intent */
    struct l2_vlan_tmp *vlans;      /* intent only */
};

/* Feature registration */
extern const struct node_feature_ops feature_bridge_ops;
/* Shared parser/serializer for scalar attributes of bridge and bridge-port. */
int feature_bridge_param_parse(const char *js, const jsmntok_t *key,
                               const jsmntok_t *val, enum bridge_param_kind kind,
                               struct bridge_params *params);
void feature_bridge_params_save(FILE *out, enum bridge_param_kind kind,
                                const struct bridge_params *params, bool *first);
