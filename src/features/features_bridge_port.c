#include <errno.h>
#include <string.h>
#include <stdlib.h>

#include "config.h"
#include "config_helper.h"
#include "features/features.h"
#include "graph.h"

#include "features/features_bridge_port.h"
#include "features/features_master.h"

static int feat_bridge_port_parse(const char *js,
                                  const jsmntok_t *toks,
                                  int *idx,
                                  struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];

    if (obj->type != JSMN_OBJECT)
        return -EINVAL;

    struct feat_bridge_port *bp = calloc(1, sizeof(*bp));
    if (!bp)
        return -ENOMEM;

    bp->base.type = FEAT_BRIDGE_PORT;

    int pairs = obj->size;
    int i = *idx + 1;

    for (int p = 0; p < pairs; p++) {
        const jsmntok_t *k = &toks[i++];
        const jsmntok_t *v = &toks[i];

        if (k->type != JSMN_STRING)
            goto fail;

        if (jsoneq(js, k, "vlans") == 0) {
            if (v->type != JSMN_ARRAY)
                goto fail;

            if (parse_vlan_array(js, toks, &i, &bp->vlans) < 0)
                goto fail;

            continue;
        }

        /* unknown key inside "bridge-port" */
        goto fail;
    }

    node_tmp_add_feature(n, &bp->base);
    *idx = i;
    return 0;

fail:
    free_l2_vlan_tmp(bp->vlans);
    free(bp);
    return -EINVAL;
}

static int feat_bridge_port_validate(struct graph *g,
                                     struct node *n,
                                     struct node_feature *f)
{
    (void)g;
    struct feat_bridge_port *bp = (struct feat_bridge_port *)f;

    /* Must have a master */
    if (!node_feature_find(n, FEAT_MASTER))
        return FAIL_TOPOLOGY;

    bool seen_pvid = false;

    for (struct l2_vlan_tmp *v = bp->vlans; v; v = v->next) {
        if (v->vid < 1 || v->vid > 4094)
            return FAIL_TOPOLOGY;

        if (v->pvid) {
            if (seen_pvid)
                return FAIL_TOPOLOGY;
            seen_pvid = true;
        }

        /* Duplicate VID check */
        for (struct l2_vlan_tmp *u = bp->vlans; u != v; u = u->next) {
            if (u->vid == v->vid)
                return FAIL_TOPOLOGY;
        }
    }

    return 0;
}

static int feat_bridge_port_resolve(struct graph *g,
                                    struct node *n,
                                    struct node_feature *f)
{
    (void)g;
    struct feat_bridge_port *bp = (struct feat_bridge_port *)f;

    struct feat_master *fm =
        (struct feat_master *)node_feature_find(n, FEAT_MASTER);

    if (!fm || !fm->master)
        return FAIL_TOPOLOGY;

    struct node *br = fm->master;

    /* Master must actually be a bridge */
    if (!br->topo.is_bridge)
        return FAIL_TOPOLOGY;

    n->topo.is_bridge_port = true;

    /* Convert VLAN intent → runtime VLANs */
    n->topo.vlans = l2_vlan_from_tmp(bp->vlans);
    if (!n->topo.vlans && bp->vlans)
        return -ENOMEM;

    /* Free config intent */
    free_l2_vlan_tmp(bp->vlans);
    bp->vlans = NULL;

    return 0;
}

const struct node_feature_ops feature_bridge_port_ops = {
        .type     = FEAT_BRIDGE_PORT,
        .name     = "bridge-port",
        .parse    = feat_bridge_port_parse,
        .validate = feat_bridge_port_validate,
        .resolve  = feat_bridge_port_resolve,
        .cap_check = NULL,
};