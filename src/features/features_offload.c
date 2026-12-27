#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_offload.h"
#include "kernel/kernel_virtual.h"

static int offload_parse(const char *js, const jsmntok_t *toks,
                         int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT || !obj->size)
        return -EINVAL;
    struct feat_offload *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_OFFLOAD;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned int k;
        for (k = 0; k < OFF_COUNT; k++)
            if (!jsoneq(js, key, offload_names[k]))
                break;
        int b;
        if (k == OFF_COUNT || (f->attrs.fields & OFF_BIT(k)) ||
            tok_bool(js, val, &b)) {
            free(f);
            return -EINVAL;
        }
        f->attrs.fields |= OFF_BIT(k);
        if (b)
            f->attrs.enabled |= OFF_BIT(k);
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
}

static int offload_validate(struct graph *g, struct node *n,
                            struct node_feature *f)
{
    (void)g;
    return (n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
           kernel_virtual_name_valid(n->id) &&
           node_feature_find(n, FEAT_OFFLOAD) == f ? 0 : FAIL_TOPOLOGY;
}

const struct node_feature_ops feature_offload_ops = {
    .type = FEAT_OFFLOAD, .name = "offload",
    .parse = offload_parse, .validate = offload_validate,
};

void feature_offload_save(struct node *n, FILE *out)
{
    const struct feat_offload *f =
        (const struct feat_offload *)node_feature_find(n, FEAT_OFFLOAD);
    if (!f)
        return;
    fprintf(out, ", \"offload\": {");
    bool first = true;
    for (unsigned int k = 0; k < OFF_COUNT; k++) {
        if (!(f->attrs.fields & OFF_BIT(k)))
            continue;
        fprintf(out, "%s \"%s\": %s", first ? "" : ",", offload_names[k],
                f->attrs.enabled & OFF_BIT(k) ? "true" : "false");
        first = false;
    }
    fprintf(out, " }");
}
