#pragma once

#include "node.h"          /* node_feature_type_t, struct node_feature */

/* forward declarations only */
struct graph;
struct node;
struct node_tmp;
struct jsmntok;

/*
 * Feature operation table
 */
struct node_feature_ops {
    node_feature_type_t type;
    const char *name;

    /* config / parse phase */
    int (*parse)(const char *js,
                 const struct jsmntok *toks,
                 int *idx,
                 struct node_tmp *n);

    /* Graph preparation phases must be pure intent checks: no kernel I/O.
     * lnmgrd --check uses the same path without starting the event loop. */
    int (*validate)(struct graph *,
                    struct node *,
                    struct node_feature *);

    int (*resolve)(struct graph *,
                   struct node *,
                   struct node_feature *);

    int (*cap_check)(struct graph *,
                     struct node *,
                     struct node_feature *);
};

/* lookup helpers */
struct node_feature *
node_feature_find(struct node *n, node_feature_type_t type);

const struct node_feature_ops *
node_feature_ops_lookup_name(const char *name);

const struct node_feature_ops *
node_feature_ops_lookup_type(node_feature_type_t type);

void node_features_free(struct node_feature *f);
