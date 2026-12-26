#include <errno.h>

#include "graph.h"
#include "actions/actions_tunnel.h"
#include "features/features_tunnel.h"
#include "kernel/kernel_link.h"

static action_result_t materialize(struct node *n)
{
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    if (!f)
        return action_result(n, -EINVAL, "tunnel_create", 0);
    const char *dev = f->dev[0] ? f->dev : NULL;
    int ret = feature_tunnel6_kind(n->kind) ?
        kernel_tunnel6_create(n->id, n->kind, dev, &f->attrs, &f->ip6) :
        kernel_tunnel_create(n->id, n->kind, dev, &f->attrs);
    return action_result(n, ret, "tunnel_create", 0);
}

static action_result_t activate(struct node *n)
{
    return action_result(n, kernel_link_set_up(n->id), "link_up", 0);
}

#define TUN_OPS(name, k) const struct action_ops action_##name##_ops = { \
    .kind = k, .materialize = materialize, .activate = activate, \
}
TUN_OPS(gre, KIND_LINK_GRE);
TUN_OPS(gretap, KIND_LINK_GRETAP);
TUN_OPS(ipip, KIND_LINK_IPIP);
TUN_OPS(sit, KIND_LINK_SIT);
TUN_OPS(ip6gre, KIND_LINK_IP6GRE);
TUN_OPS(ip6gretap, KIND_LINK_IP6GRETAP);
TUN_OPS(ip6tnl, KIND_LINK_IP6TNL);
