#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/if_link.h>

#include "config.h"
#include "graph.h"
#include "config_helper.h"
#include "kernel/kernel_virtual.h"
#include "features/features_macipvlan.h"

struct choice {
    const char *name;
    uint32_t value;
};

static const struct choice mac_modes[] = {
    {"private", MACVLAN_MODE_PRIVATE}, {"vepa", MACVLAN_MODE_VEPA},
    {"bridge", MACVLAN_MODE_BRIDGE}, {"passthru", MACVLAN_MODE_PASSTHRU},
};
static const struct choice ip_modes[] = {
    {"l2", IPVLAN_MODE_L2}, {"l3", IPVLAN_MODE_L3}, {"l3s", IPVLAN_MODE_L3S},
};
static const struct choice ip_flags[] = {
    {"bridge", 0}, {"private", IPVLAN_F_PRIVATE}, {"vepa", IPVLAN_F_VEPA},
};

static int parse_choice(const char *js, const jsmntok_t *t,
                        const struct choice *choices, size_t count,
                        uint32_t *value)
{
    for (size_t i = 0; i < count; i++)
        if (!jsoneq(js, t, choices[i].name)) {
            *value = choices[i].value;
            return 0;
        }
    return -EINVAL;
}

static const char *choice_name(const struct choice *choices, size_t count,
                               uint32_t value)
{
    for (size_t i = 0; i < count; i++)
        if (choices[i].value == value)
            return choices[i].name;
    return NULL;
}

const char *macipvlan_mode_name(bool ipvlan, uint32_t value)
{
    /* Externally configured source mode is observable, not configurable. */
    if (!ipvlan && value == MACVLAN_MODE_SOURCE)
        return "source";
    return choice_name(ipvlan ? ip_modes : mac_modes,
                       ipvlan ? ARRAY_SIZE(ip_modes) : ARRAY_SIZE(mac_modes), value);
}

const char *ipvlan_flag_name(uint16_t value)
{
    return choice_name(ip_flags, ARRAY_SIZE(ip_flags), value);
}

static int parse(const char *js, const jsmntok_t *toks,
                 int *idx, struct node_tmp *n, bool ipvlan)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_macipvlan *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = ipvlan ? FEAT_IPVLAN : FEAT_MACVLAN;
    f->attrs.mode = ipvlan ? IPVLAN_MODE_L3 : MACVLAN_MODE_VEPA;
    int i = *idx + 1;
    for (int p = 0; p < obj->size; p++) {
        const jsmntok_t *key = &toks[i++];
        const jsmntok_t *v = &toks[i++];
        if (!jsoneq(js, key, "mode") && !f->attrs.mode_set) {
            if (parse_choice(js, v, ipvlan ? ip_modes : mac_modes,
                             ipvlan ? ARRAY_SIZE(ip_modes) : ARRAY_SIZE(mac_modes),
                             &f->attrs.mode))
                goto invalid;
            f->attrs.mode_set = true;
        } else if (ipvlan && !jsoneq(js, key, "flag") && !f->attrs.flags_set) {
            uint32_t flags;
            if (parse_choice(js, v, ip_flags, ARRAY_SIZE(ip_flags), &flags))
                goto invalid;
            f->attrs.flags = (uint16_t)flags;
            f->attrs.flags_set = true;
        } else if (!ipvlan && !jsoneq(js, key, "nopromisc") && !f->attrs.flags_set) {
            int flag;
            if (tok_bool(js, v, &flag))
                goto invalid;
            f->attrs.flags = flag ? MACVLAN_FLAG_NOPROMISC : 0;
            f->attrs.flags_set = true;
        } else {
            goto invalid;
        }
    }
    if (!ipvlan && f->attrs.flags_set && f->attrs.mode != MACVLAN_MODE_PASSTHRU)
        goto invalid;
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int mac_parse(const char *js, const jsmntok_t *toks,
                     int *idx, struct node_tmp *n)
{
    return parse(js, toks, idx, n, false);
}

static int ip_parse(const char *js, const jsmntok_t *toks,
                    int *idx, struct node_tmp *n)
{
    return parse(js, toks, idx, n, true);
}

static int validate(struct graph *g, struct node *n, struct node_feature *f)
{
    (void)g;
    if (n->kind != (f->type == FEAT_IPVLAN ? KIND_LINK_IPVLAN : KIND_LINK_MACVLAN) ||
        node_feature_find(n, f->type) != f)
        return FAIL_TOPOLOGY;
    return 0;
}

const struct node_feature_ops feature_macvlan_ops = {
    .type = FEAT_MACVLAN, .name = "macvlan",
    .parse = mac_parse, .validate = validate,
};
const struct node_feature_ops feature_ipvlan_ops = {
    .type = FEAT_IPVLAN, .name = "ipvlan",
    .parse = ip_parse, .validate = validate,
};

bool feature_macipvlan_kind(node_kind_t kind)
{
    return kind == KIND_LINK_MACVLAN || kind == KIND_LINK_IPVLAN;
}

void feature_macipvlan_attrs(struct node *n, struct macipvlan_attrs *attrs)
{
    const struct feat_macipvlan *f = (const struct feat_macipvlan *)
        node_feature_find(n, n->kind == KIND_LINK_IPVLAN ? FEAT_IPVLAN : FEAT_MACVLAN);
    *attrs = f ? f->attrs : (struct macipvlan_attrs){
        .mode = n->kind == KIND_LINK_IPVLAN ? IPVLAN_MODE_L3 : MACVLAN_MODE_VEPA,
    };
}

int feature_macipvlan_validate_node(struct graph *g, struct node *n)
{
    if (!feature_macipvlan_kind(n->kind))
        return 0;
    /* These initially are standalone upper links; Linux collapses direct
     * macvlan-on-macvlan and ipvlan-on-ipvlan chains to the real lower link. */
    if (!kernel_virtual_name_valid(n->id) || !n->topo.parent ||
        n->topo.master || feature_macipvlan_kind(n->topo.parent->kind) ||
        (n->kind == KIND_LINK_IPVLAN && node_feature_find(n, FEAT_LINK_ADDRESS)))
        return -EINVAL;

    if (!n->enabled || !n->auto_up)
        return 0;
    struct macipvlan_attrs attrs;
    feature_macipvlan_attrs(n, &attrs);
    for (struct node *other = g->nodes; other; other = other->next) {
        if (!strcmp(other->id, n->id) || !other->enabled || !other->auto_up ||
            other->topo.parent != n->topo.parent ||
            !feature_macipvlan_kind(other->kind))
            continue;
        if (other->kind != n->kind)
            return -EINVAL; /* incompatible RX handlers on one lower link */
        struct macipvlan_attrs o;
        feature_macipvlan_attrs(other, &o);
        if (n->kind == KIND_LINK_IPVLAN) {
            if (attrs.mode != o.mode || attrs.flags != o.flags)
                return -EINVAL; /* operating mode and flags belong to the port */
        } else if (attrs.mode == MACVLAN_MODE_PASSTHRU ||
                   o.mode == MACVLAN_MODE_PASSTHRU) {
            return -EINVAL; /* exclusive passthru child */
        }
    }
    return 0;
}

void feature_macipvlan_save(struct node *n, FILE *out)
{
    bool ipvlan = n->kind == KIND_LINK_IPVLAN;
    const struct feat_macipvlan *f = (const struct feat_macipvlan *)
        node_feature_find(n, ipvlan ? FEAT_IPVLAN : FEAT_MACVLAN);
    if (!f)
        return;
    fprintf(out, ", \"%s\": {", ipvlan ? "ipvlan" : "macvlan");
    if (f->attrs.mode_set)
        fprintf(out, " \"mode\": \"%s\"", macipvlan_mode_name(ipvlan, f->attrs.mode));
    if (f->attrs.flags_set) {
        if (f->attrs.mode_set)
            fprintf(out, ",");
        if (ipvlan)
            fprintf(out, " \"flag\": \"%s\"",
                    ipvlan_flag_name(f->attrs.flags));
        else
            fprintf(out, " \"nopromisc\": %s", f->attrs.flags ? "true" : "false");
    }
    fprintf(out, " }");
}
