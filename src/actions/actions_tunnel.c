#include <errno.h>

#include "graph.h"
#include "actions/actions_tunnel.h"
#include "features/features_tunnel.h"
#include "features/features_overlay.h"
#include "kernel/kernel_link.h"

static action_result_t materialize(struct node *n)
{
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    if (!f)
        return action_result(n, -EINVAL, "tunnel_create", 0);
    const char *dev = f->dev[0] ? f->dev : NULL;
    int ret = feature_vti_kind(n->kind) ?
        kernel_vti_create(n->id, n->kind, dev, &f->attrs, &f->ip6) :
        feature_tunnel6_kind(n->kind) ?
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
TUN_OPS(vti, KIND_LINK_VTI);
TUN_OPS(vti6, KIND_LINK_VTI6);

static action_result_t xfrm_materialize(struct node *n)
{
    const struct feat_xfrm *f = (const struct feat_xfrm *)node_feature_find(n, FEAT_XFRM);
    return action_result(n, f ? kernel_xfrm_create(n->id, f->dev[0] ? f->dev : NULL,
                         f->if_id, f->external) : -EINVAL, "xfrm_create", 0);
}

const struct action_ops action_xfrm_ops = {
    .kind = KIND_LINK_XFRM, .materialize = xfrm_materialize, .activate = activate,
};

static action_result_t overlay_materialize(struct node *n)
{
    const struct feat_overlay *f = feature_overlay_find(n);
    return action_result(n, f ? kernel_overlay_create(n->id, n->kind,
                         f->dev[0] ? f->dev : NULL, &f->attrs) : -EINVAL,
                         "overlay_create", 0);
}

const struct action_ops action_vxlan_ops = {
    .kind = KIND_LINK_VXLAN, .materialize = overlay_materialize, .activate = activate,
};
const struct action_ops action_geneve_ops = {
    .kind = KIND_LINK_GENEVE, .materialize = overlay_materialize, .activate = activate,
};
