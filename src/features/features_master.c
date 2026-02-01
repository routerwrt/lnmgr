#include <errno.h>
#include <string.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"

#include "features/features.h"
#include "features/features_master.h"


static int feat_master_parse(const char *js,
                  const jsmntok_t *toks,
                  int *idx,
                  struct node_tmp *n)
{
    const jsmntok_t *v = &toks[*idx];

    if (v->type != JSMN_STRING)
        return -EINVAL;

    struct feat_master *fm = calloc(1, sizeof(*fm));
    if (!fm)
        return -ENOMEM;

    fm->base.type = FEAT_MASTER;
    fm->master_id = tok_strdup(js, v);

    node_tmp_add_feature(n, &fm->base);

    *idx = tok_skip(toks, *idx);
    return 0;
}

static int feat_master_validate(struct graph *g,
                                struct node *n,
                                struct node_feature *f)
{
    (void)g;
    struct feat_master *fm = (struct feat_master *)f;

    if (!fm->master_id || !fm->master_id[0])
        return FAIL_TOPOLOGY;

    if (strcmp(fm->master_id, n->id) == 0)
        return FAIL_TOPOLOGY;

    /* Only one master feature per node */
    for (struct node_feature *x = n->features; x; x = x->next) {
        if (x != f && x->type == FEAT_MASTER)
            return FAIL_TOPOLOGY;
    }

    return 0;
}

static int feat_master_resolve(struct graph *g,
                               struct node *n,
                               struct node_feature *f)
{
    struct feat_master *fm = (struct feat_master *)f;

    fm->master = graph_find_node(g, fm->master_id);
    if (!fm->master)
        return FAIL_TOPOLOGY;

    /* Wire topology */
    n->topo.master = fm->master;
    n->topo.slave_next = fm->master->topo.slaves;
    fm->master->topo.slaves = n;

    return 0;
}

const struct node_feature_ops feature_master_ops = {
    .type     = FEAT_MASTER,
    .name     = "master",
    .parse    = feat_master_parse,
    .validate = feat_master_validate,
    .resolve  = feat_master_resolve,
};
