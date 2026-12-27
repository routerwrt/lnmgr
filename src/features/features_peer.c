#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_peer.h"
#include "kernel/kernel_virtual.h"

static int peer_parse(const char *js, const jsmntok_t *toks,
                      int *idx, struct node_tmp *n)
{
    const jsmntok_t *t = &toks[*idx];
    if (t->type != JSMN_STRING || t->end - t->start >= IF_NAMESIZE ||
        t->end <= t->start)
        return -EINVAL;

    struct feat_peer *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;

    tok_strncpy(js, t, f->name, sizeof(f->name));
    if (!kernel_virtual_name_valid(f->name)) {
        free(f);
        return -EINVAL;
    }
    f->base.type = FEAT_PEER;
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static bool pair_kind(node_kind_t kind)
{
    return kind == KIND_LINK_VETH || kind == KIND_LINK_VXCAN;
}

static bool passive_peer(node_kind_t pair, node_kind_t other)
{
    return other == KIND_LINK_GENERIC ||
           (pair == KIND_LINK_VETH && other == KIND_LINK_ETHERNET);
}

static int peer_validate(struct graph *g, struct node *n,
                         struct node_feature *f)
{
    (void)g;
    const struct feat_peer *peer = (const struct feat_peer *)f;
    if (!pair_kind(n->kind) ||
        node_feature_find(n, FEAT_PEER) != f ||
        !strcmp(n->id, peer->name))
        return FAIL_TOPOLOGY;
    return 0;
}

const struct node_feature_ops feature_peer_ops = {
    .type = FEAT_PEER,
    .name = "peer",
    .parse = peer_parse,
    .validate = peer_validate,
};

/* A peer is a name, not a dependency edge. The second endpoint may be
 * absent from the graph, independently observed, or declared reciprocally. */
int feature_peer_validate_node(struct graph *g, struct node *n)
{
    const struct feat_peer *peer =
        (const struct feat_peer *)node_feature_find(n, FEAT_PEER);
    if ((n->kind == KIND_LINK_DUMMY || pair_kind(n->kind)) &&
        !kernel_virtual_name_valid(n->id))
        return -EINVAL;
    if (pair_kind(n->kind) && !peer)
        return -EINVAL;

    for (struct node *other = g->nodes; other; other = other->next) {
        if (!strcmp(other->id, n->id))
            continue; /* including the old node during REPLACE */
        const struct feat_peer *op =
            (const struct feat_peer *)node_feature_find(other, FEAT_PEER);
        if (peer && op && !strcmp(peer->name, op->name))
            return -EINVAL; /* two creators claim the same endpoint */
        if (op && !strcmp(op->name, n->id)) {
            if (pair_kind(n->kind)) {
                if (n->kind != other->kind || !peer || strcmp(peer->name, other->id))
                    return -EINVAL;
            } else if (!passive_peer(other->kind, n->kind)) {
                return -EINVAL;
            }
        }
        if (peer && !strcmp(peer->name, other->id)) {
            if (pair_kind(other->kind)) {
                if (n->kind != other->kind || !op || strcmp(op->name, n->id))
                    return -EINVAL;
            } else if (!passive_peer(n->kind, other->kind)) {
                return -EINVAL;
            }
        }
    }
    return 0;
}
