#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_vpn.h"

static int ovpn_parse(const char *js, const jsmntok_t *toks,
                      int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT || obj->size != 1 ||
        jsoneq(js, obj + 1, "mode"))
        return -EINVAL;

    enum lnmgr_ovpn_mode mode;
    if (!jsoneq(js, obj + 2, "p2p"))
        mode = LNMGR_OVPN_P2P;
    else if (!jsoneq(js, obj + 2, "mp"))
        mode = LNMGR_OVPN_MP;
    else
        return -EINVAL;

    struct feat_ovpn *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_OVPN;
    f->mode = mode;
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int ovpn_validate(struct graph *g, struct node *n,
                         struct node_feature *f)
{
    (void)g;
    return n->kind == KIND_LINK_OVPN && node_feature_find(n, FEAT_OVPN) == f ?
           0 : FAIL_TOPOLOGY;
}

const struct node_feature_ops feature_ovpn_ops = {
    .type = FEAT_OVPN, .name = "ovpn",
    .parse = ovpn_parse, .validate = ovpn_validate,
};

bool feature_vpn_kind(node_kind_t kind)
{
    return kind == KIND_LINK_WIREGUARD || kind == KIND_LINK_OVPN;
}

int feature_vpn_validate_node(struct node *n)
{
    if (!feature_vpn_kind(n->kind))
        return 0;
    return kernel_virtual_name_valid(n->id) &&
           !node_feature_find(n, FEAT_LINK_ADDRESS) ? 0 : -EINVAL;
}

void feature_ovpn_save(struct node *n, FILE *out)
{
    const struct feat_ovpn *f =
        (const struct feat_ovpn *)node_feature_find(n, FEAT_OVPN);
    if (f)
        fprintf(out, ", \"ovpn\": { \"mode\": \"%s\" }",
                f->mode == LNMGR_OVPN_MP ? "mp" : "p2p");
}
