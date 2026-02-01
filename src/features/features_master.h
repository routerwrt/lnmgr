
#pragma once

#include "features/features.h"

struct feat_master {
    struct node_feature base;

    /* config intent: the master node id */
    char *master_id;

    /* resolved pointer after graph build (optional) */
    struct node *master;
};

/* Export exactly ONE symbol */
extern const struct node_feature_ops feature_master_ops;