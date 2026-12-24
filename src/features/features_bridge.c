#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"

#include "features/features.h"
#include "features/features_bridge.h"

static int feat_bridge_parse(const char *js,
                             const jsmntok_t *toks,
                             int *idx,
                             struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];

    if (obj->type != JSMN_OBJECT)
        return -EINVAL;

    struct feat_bridge *fb = calloc(1, sizeof(*fb));
    if (!fb)
        return -ENOMEM;

    fb->base.type = FEAT_BRIDGE;

    bool have_vlans = false;
    bool have_filtering = false;
    int pairs = obj->size;
    int i = *idx + 1;

    for (int p = 0; p < pairs; p++) {
        const jsmntok_t *k = &toks[i++];
        const jsmntok_t *v = &toks[i];

        if (k->type != JSMN_STRING)
            goto fail;

        if (jsoneq(js, k, "vlans") == 0) {
            if (have_vlans || v->type != JSMN_ARRAY)
                goto fail;
            have_vlans = true;

            if (parse_vlan_array(js, toks, &i, &fb->vlans) < 0)
                goto fail;

            continue;
        }

        if (jsoneq(js, k, "vlan_filtering") == 0) {
            int enable;
            if (have_filtering || tok_bool(js, v, &enable) < 0)
                goto fail;
            have_filtering = true;
            fb->vlan_filtering = enable;
            i++;
            continue;
        }

        /* unknown key inside "bridge" */
        goto fail;
    }

    node_tmp_add_feature(n, &fb->base);
    *idx = i;
    return 0;

fail:
    free_l2_vlan_tmp(fb->vlans);
    free(fb);
    return -EINVAL;
}

static int feat_bridge_validate(struct graph *g,
                                struct node *n,
                                struct node_feature *f)
{
    (void)g;
    if (node_feature_find(n, FEAT_BRIDGE) != f)
        return FAIL_TOPOLOGY;
    if (n->kind != KIND_L2_BRIDGE)
        return FAIL_TOPOLOGY;

    struct feat_bridge *fb = (struct feat_bridge *)f;

    bool seen_pvid = false;

    for (struct l2_vlan_tmp *v = fb->vlans; v; v = v->next) {

        if (v->vid < 1 || v->vid > 4094)
            return FAIL_TOPOLOGY;

        if (v->pvid) {
            if (seen_pvid)
                return FAIL_TOPOLOGY;
            seen_pvid = true;
        }

        /* duplicate VID check */
        for (struct l2_vlan_tmp *u = fb->vlans; u != v; u = u->next) {
            if (u->vid == v->vid)
                return FAIL_TOPOLOGY;
        }
    }

    return 0;
}

static int feat_bridge_resolve(struct graph *g,
                               struct node *n,
                               struct node_feature *f)
{

    (void)g;
    struct feat_bridge *fb = (struct feat_bridge *)f;

    n->topo.vlan_filtering = fb->vlan_filtering;

    /* Convert config-time VLAN intent into resolved membership */
    if (fb->vlans) {
        n->topo.vlans = l2_vlan_from_tmp(fb->vlans);
        if (!n->topo.vlans)
            return -ENOMEM;
    }

    /* Config intent is no longer needed after resolve */
    free_l2_vlan_tmp(fb->vlans);
    fb->vlans = NULL;

    return 0;
}

const struct node_feature_ops feature_bridge_ops = {
        .type     = FEAT_BRIDGE,
        .name     = "bridge",
        .parse    = feat_bridge_parse,
        .validate = feat_bridge_validate,
        .resolve  = feat_bridge_resolve,
        .cap_check = NULL,
};
