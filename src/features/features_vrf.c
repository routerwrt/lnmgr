#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_vrf.h"
#include "kernel/kernel_vrf.h"

static int vrf_parse(const char *js, const jsmntok_t *toks,
                     int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT || obj->size != 1 ||
        jsoneq(js, obj + 1, "table"))
        return -EINVAL;
    const jsmntok_t *v = obj + 2;
    if (v->type != JSMN_PRIMITIVE || v->start >= v->end)
        return -EINVAL;
    uint32_t table = 0;
    for (int i = v->start; i < v->end; i++) {
        unsigned int digit = (unsigned int)(js[i] - '0');
        if (digit > 9 || table > (UINT32_MAX - digit) / 10u)
            return -EINVAL;
        table = table * 10u + digit;
    }
    if (!kernel_vrf_table_valid(table))
        return -EINVAL;
    struct feat_vrf *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_VRF;
    f->table = table;
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int vrf_validate(struct graph *g, struct node *n,
                        struct node_feature *f)
{
    (void)g;
    return n->kind == KIND_L3_VRF && node_feature_find(n, FEAT_VRF) == f ?
           0 : FAIL_TOPOLOGY;
}

void feature_vrf_save(struct node *n, FILE *out)
{
    const struct feat_vrf *f =
        (const struct feat_vrf *)node_feature_find(n, FEAT_VRF);
    if (f)
        fprintf(out, ", \"vrf\": { \"table\": %" PRIu32 " }", f->table);
}

const struct node_feature_ops feature_vrf_ops = {
    .type = FEAT_VRF, .name = "vrf",
    .parse = vrf_parse, .validate = vrf_validate,
};
