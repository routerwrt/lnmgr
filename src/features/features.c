#include <stdint.h>
#include <string.h>

#include "node.h"
#include "graph.h"
#include "config_helper.h"

#include "features/features.h"
#include "features/features_master.h"
#include "features/features_bridge.h"
#include "features/features_bridge_port.h"


static const struct node_feature_ops *all_features[] = {
    &feature_master_ops,
    &feature_bridge_ops,
    &feature_bridge_port_ops,
};


struct node_feature *
node_feature_find(struct node *n, node_feature_type_t type)
{
    for (struct node_feature *f = n->features; f; f = f->next) {
        if (f->type == type)
            return f;
    }
    return NULL;
}

const struct node_feature_ops *
node_feature_ops_lookup_type(node_feature_type_t type)
{
    for (size_t i = 0; i < ARRAY_SIZE(all_features); i++) {
        const struct node_feature_ops *ops = all_features[i];

        if (ops->type == type)
            return ops;
    }

    return NULL;
}

const struct node_feature_ops *
node_feature_ops_lookup_name(const char *name)
{
    if (!name)
        return NULL;

    for (size_t i = 0; i < ARRAY_SIZE(all_features); i++) {
        const struct node_feature_ops *ops = all_features[i];

        if (ops->name && strcmp(ops->name, name) == 0)
            return ops;
    }

    return NULL;
}