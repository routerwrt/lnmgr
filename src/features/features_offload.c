#include <errno.h>
#include <inttypes.h>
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

static const struct node_feature_ops *const param_ops[ET_PARAMS_COUNT] = {
    [ET_PARAMS_CHANNELS] = &feature_channels_ops,
    [ET_PARAMS_RINGS] = &feature_rings_ops,
    [ET_PARAMS_PAUSE] = &feature_pause_ops,
};

const struct feat_ethtool_params *feature_ethtool_params_find(
    struct node *n, enum ethtool_param_kind kind)
{
    return (const struct feat_ethtool_params *)node_feature_find(n, param_ops[kind]->type);
}

bool feature_ethtool_params_present(struct node *n)
{
    for (unsigned i = 0; i < ET_PARAMS_COUNT; i++)
        if (feature_ethtool_params_find(n, i))
            return true;
    return false;
}

static int params_parse(const char *js, const jsmntok_t *toks,
                        int *idx, struct node_tmp *n, enum ethtool_param_kind kind)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT || !obj->size)
        return -EINVAL;
    struct feat_ethtool_params *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = param_ops[kind]->type;
    unsigned count = kind == ET_PARAMS_PAUSE ? 3 : 4;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned k;
        for (k = 0; k < count; k++)
            if (!jsoneq(js, key, ethtool_param_names[kind][k]))
                break;
        if (k == count || (f->params.fields & (1u << k)))
            goto invalid;
        if (kind == ET_PARAMS_PAUSE) {
            int b;
            if (tok_bool(js, val, &b))
                goto invalid;
            f->params.value[k] = b;
        } else if (tok_uint32(js, val, &f->params.value[k])) {
            goto invalid;
        }
        f->params.fields |= 1u << k;
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int params_validate(struct graph *g, struct node *n, struct node_feature *f)
{
    (void)g;
    return (n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
           kernel_virtual_name_valid(n->id) &&
           node_feature_find(n, f->type) == f ? 0 : FAIL_TOPOLOGY;
}

#define PARAM_FEATURE(group, feature, kind) \
static int group##_parse(const char *js, const jsmntok_t *toks, \
                         int *idx, struct node_tmp *n) \
{ return params_parse(js, toks, idx, n, kind); } \
const struct node_feature_ops feature_##group##_ops = { \
    .type = feature, .name = #group, \
    .parse = group##_parse, .validate = params_validate, \
}

PARAM_FEATURE(channels, FEAT_CHANNELS, ET_PARAMS_CHANNELS);
PARAM_FEATURE(rings, FEAT_RINGS, ET_PARAMS_RINGS);
PARAM_FEATURE(pause, FEAT_PAUSE, ET_PARAMS_PAUSE);

void feature_ethtool_params_save(struct node *n, FILE *out)
{
    for (unsigned kind = 0; kind < ET_PARAMS_COUNT; kind++) {
        const struct feat_ethtool_params *f = feature_ethtool_params_find(n, kind);
        if (!f)
            continue;
        fprintf(out, ", \"%s\": {", param_ops[kind]->name);
        bool first = true;
        for (unsigned i = 0; i < 4; i++) {
            if (!(f->params.fields & (1u << i)))
                continue;
            fprintf(out, "%s \"%s\": ", first ? "" : ",",
                    ethtool_param_names[kind][i]);
            if (kind == ET_PARAMS_PAUSE)
                fputs(f->params.value[i] ? "true" : "false", out);
            else
                fprintf(out, "%" PRIu32, f->params.value[i]);
            first = false;
        }
        fprintf(out, " }");
    }
}
