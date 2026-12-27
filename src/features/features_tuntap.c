#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_tuntap.h"
#include "kernel/kernel_virtual.h"

static const char *const names[] = {
    [TT_USER] = "user", [TT_GROUP] = "group", [TT_PI] = "pi",
    [TT_VNET_HDR] = "vnet_hdr", [TT_MULTI_QUEUE] = "multi_queue",
};

static int parse(const char *js, const jsmntok_t *toks,
                 int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_tuntap *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_TUNTAP;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned int k;
        for (k = 0; k < ARRAY_SIZE(names); k++)
            if (!jsoneq(js, key, names[k]))
                break;
        if (k == ARRAY_SIZE(names) || (f->attrs.fields & TT_FIELD(k)))
            goto invalid;
        f->attrs.fields |= TT_FIELD(k);
        if (k == TT_USER || k == TT_GROUP) {
            uint32_t *id = k == TT_USER ? &f->attrs.user : &f->attrs.group;
            if (tok_uint32(js, val, id) || *id == UINT32_MAX)
                goto invalid;
        } else {
            int b;
            if (tok_bool(js, val, &b))
                goto invalid;
            if (b)
                f->attrs.flags |= TT_FIELD(k);
        }
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int validate(struct graph *g, struct node *n, struct node_feature *f)
{
    (void)g;
    return (n->kind == KIND_LINK_TUN || n->kind == KIND_LINK_TAP) &&
           node_feature_find(n, FEAT_TUNTAP) == f ? 0 : FAIL_TOPOLOGY;
}

const struct node_feature_ops feature_tuntap_ops = {
    .type = FEAT_TUNTAP, .name = "tuntap", .parse = parse, .validate = validate,
};

int feature_tuntap_validate_node(struct node *n)
{
    if (n->kind != KIND_LINK_TUN && n->kind != KIND_LINK_TAP &&
        n->kind != KIND_LINK_IFB)
        return 0;
    if (!kernel_virtual_name_valid(n->id) ||
        (n->kind == KIND_LINK_TUN && node_feature_find(n, FEAT_LINK_ADDRESS)))
        return -EINVAL;
    return 0;
}

void feature_tuntap_save(struct node *n, FILE *out)
{
    const struct feat_tuntap *f =
        (const struct feat_tuntap *)node_feature_find(n, FEAT_TUNTAP);
    if (!f)
        return;
    fprintf(out, ", \"tuntap\": {");
    bool first = true;
    for (unsigned int k = 0; k < ARRAY_SIZE(names); k++) {
        if (!(f->attrs.fields & TT_FIELD(k)))
            continue;
        fprintf(out, "%s \"%s\": ", first ? "" : ",", names[k]);
        first = false;
        if (k == TT_USER || k == TT_GROUP)
            fprintf(out, "%u", k == TT_USER ? f->attrs.user : f->attrs.group);
        else
            fprintf(out, "%s", f->attrs.flags & TT_FIELD(k) ? "true" : "false");
    }
    fprintf(out, " }");
}
