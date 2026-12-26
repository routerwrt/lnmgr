#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_vlan.h"
#include "features/features_macipvlan.h"

static int parent_parse(const char *js, const jsmntok_t *toks,
                        int *idx, struct node_tmp *n)
{
    if (toks[*idx].type != JSMN_STRING)
        return -EINVAL;

    struct feat_parent *fp = calloc(1, sizeof(*fp));
    if (!fp)
        return -ENOMEM;

    fp->base.type = FEAT_PARENT;
    fp->parent_id = tok_strdup(js, &toks[*idx]);
    if (!fp->parent_id) {
        free(fp);
        return -ENOMEM;
    }

    node_tmp_add_feature(n, &fp->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int parent_validate(struct graph *g, struct node *n,
                           struct node_feature *f)
{
    (void)g;
    struct feat_parent *fp = (struct feat_parent *)f;

    if ((n->kind != KIND_LINK_VLAN && !feature_macipvlan_kind(n->kind)) ||
        !fp->parent_id[0] ||
        !strcmp(n->id, fp->parent_id) ||
        node_feature_find(n, FEAT_PARENT) != f)
        return FAIL_TOPOLOGY;

    return 0;
}

static int parent_resolve(struct graph *g, struct node *n,
                          struct node_feature *f)
{
    (void)n;
    struct feat_parent *fp = (struct feat_parent *)f;

    fp->parent = graph_find_node(g, fp->parent_id);
    if (!fp->parent)
        return FAIL_TOPOLOGY;

    const struct node_kind_desc *kd = node_kind_lookup(fp->parent->kind);
    if (!(kd->flags & NKF_PRODUCES_L2) &&
        fp->parent->kind != KIND_L2_BRIDGE)
        return FAIL_TOPOLOGY;

    return 0;
}

static int vlan_parse(const char *js, const jsmntok_t *toks,
                      int *idx, struct node_tmp *n)
{
    int vid;
    if (tok_int(js, &toks[*idx], &vid) < 0 || vid < 1 || vid > 4094)
        return -EINVAL;

    struct feat_vlan *fv = calloc(1, sizeof(*fv));
    if (!fv)
        return -ENOMEM;

    fv->base.type = FEAT_VLAN;
    fv->vid = vid;
    node_tmp_add_feature(n, &fv->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int vlan_validate(struct graph *g, struct node *n,
                         struct node_feature *f)
{
    (void)g;
    if (n->kind != KIND_LINK_VLAN ||
        node_feature_find(n, FEAT_VLAN) != f)
        return FAIL_TOPOLOGY;

    return 0;
}

const struct node_feature_ops feature_parent_ops = {
    .type = FEAT_PARENT,
    .name = "parent",
    .parse = parent_parse,
    .validate = parent_validate,
    .resolve = parent_resolve,
};

const struct node_feature_ops feature_vlan_ops = {
    .type = FEAT_VLAN,
    .name = "vid",
    .parse = vlan_parse,
    .validate = vlan_validate,
};
