#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_batadv.h"
#include "kernel/kernel_virtual.h"

static const struct {
    const char *name;
    bool boolean;
} options[BAT_OPTION_COUNT] = {
    [BAT_ROUTING_ALGO] = { "routing_algo", false },
    [BAT_ORIG_INTERVAL] = { "orig_interval", false },
    [BAT_HOP_PENALTY] = { "hop_penalty", false },
    [BAT_AGGREGATION] = { "aggregation", true },
    [BAT_FRAGMENTATION] = { "fragmentation", true },
    [BAT_BONDING] = { "bonding", true },
    [BAT_BLA] = { "bridge_loop_avoidance", true },
    [BAT_DAT] = { "distributed_arp_table", true },
    [BAT_MULTICAST_FORCEFLOOD] = { "multicast_forceflood", true },
    [BAT_MULTICAST_FANOUT] = { "multicast_fanout", false },
    [BAT_AP_ISOLATION] = { "ap_isolation", true },
    [BAT_HARD_HOP_PENALTY] = { "hop_penalty", false },
    [BAT_ELP_INTERVAL] = { "elp_interval", false },
    [BAT_THROUGHPUT_OVERRIDE] = { "throughput_override", false },
};

const char *batadv_option_name(unsigned i) { return options[i].name; }
bool batadv_option_boolean(unsigned i) { return options[i].boolean; }

static int parse_value(const char *js, const jsmntok_t *t, unsigned opt,
                       uint32_t *value)
{
    if (opt == BAT_ROUTING_ALGO) {
        for (unsigned i = 0; i < 2; i++)
            if (!jsoneq(js, t, batadv_algo_name(i))) {
                *value = i;
                return 0;
            }
        return -EINVAL;
    }
    if (t->type != JSMN_PRIMITIVE || t->start == t->end)
        return -EINVAL;
    if (options[opt].boolean) {
        size_t len = t->end - t->start;
        if (len == 4 && !memcmp(js + t->start, "true", 4))
            *value = 1;
        else if (len == 5 && !memcmp(js + t->start, "false", 5))
            *value = 0;
        else
            return -EINVAL;
        return 0;
    }
    uint32_t num = 0;
    for (int i = t->start; i < t->end; i++) {
        unsigned digit = (unsigned)(js[i] - '0');
        if (digit > 9 || num > (UINT32_MAX - digit) / 10)
            return -EINVAL;
        num = num * 10 + digit;
    }
    if ((opt == BAT_HOP_PENALTY || opt == BAT_HARD_HOP_PENALTY) && num > 255)
        return -EINVAL;
    if ((opt == BAT_ORIG_INTERVAL || opt == BAT_ELP_INTERVAL) &&
        (!num || num > INT_MAX))
        return -EINVAL;
    /* batctl numbers are in kbit/s; the kernel uses 100 kbit/s units. */
    if (opt == BAT_THROUGHPUT_OVERRIDE && num % 100)
        return -EINVAL;
    *value = num;
    return 0;
}

static int parse(const char *js, const jsmntok_t *toks, int *idx,
                 struct node_tmp *n, bool hard)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_batadv *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = hard ? FEAT_BATADV_HARDIF : FEAT_BATADV;
    unsigned start = hard ? BAT_HARD_HOP_PENALTY : 0;
    unsigned end = hard ? BAT_OPTION_COUNT : BAT_HARD_HOP_PENALTY;
    int i = *idx + 1;
    for (int p = 0; p < obj->size; p++) {
        const jsmntok_t *key = &toks[i++];
        unsigned opt;
        for (opt = start; opt < end; opt++)
            if (!jsoneq(js, key, options[opt].name))
                break;
        if (opt == end || (f->attrs.mask & (1u << opt)) ||
            parse_value(js, &toks[i++], opt, &f->attrs.value[opt])) {
            free(f);
            return -EINVAL;
        }
        f->attrs.mask |= 1u << opt;
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
}

static int mesh_parse(const char *js, const jsmntok_t *toks, int *idx,
                      struct node_tmp *n)
{
    return parse(js, toks, idx, n, false);
}

static int hardif_parse(const char *js, const jsmntok_t *toks, int *idx,
                        struct node_tmp *n)
{
    return parse(js, toks, idx, n, true);
}

static int validate(struct graph *g, struct node *n, struct node_feature *f)
{
    (void)g;
    if (node_feature_find(n, f->type) != f ||
        (f->type == FEAT_BATADV && n->kind != KIND_L2_BATADV))
        return FAIL_TOPOLOGY;
    return 0;
}

int feature_batadv_validate_node(struct node *n)
{
    bool hard = n->topo.master && n->topo.master->kind == KIND_L2_BATADV;
    const struct feat_batadv *f =
        (const struct feat_batadv *)node_feature_find(n, FEAT_BATADV_HARDIF);
    if (f && !hard)
        return -EINVAL;
    if (n->kind == KIND_L2_BATADV &&
        (!kernel_virtual_name_valid(n->id) ||
         (n->topo.master && !n->topo.is_bridge_port)))
        return -EINVAL;
    if (!hard)
        return 0;
    /* Only Ethernet-like underlays; never nest another mesh or bond here. */
    if (n->kind != KIND_LINK_ETHERNET && n->kind != KIND_LINK_WIFI &&
        n->kind != KIND_LINK_DSA_PORT && n->kind != KIND_LINK_VETH &&
        n->kind != KIND_LINK_GRETAP && n->kind != KIND_LINK_IP6GRETAP &&
        n->kind != KIND_LINK_GENERIC)
        return -EINVAL;
    /* A hardif is a mesh transport, not an IP endpoint. */
    if (node_feature_find(n, FEAT_ADDRESSES) || node_feature_find(n, FEAT_ROUTES))
        return -EINVAL;
    if (f && (f->attrs.mask & ((1u << BAT_ELP_INTERVAL) |
                              (1u << BAT_THROUGHPUT_OVERRIDE)))) {
        const struct feat_batadv *mesh = (const struct feat_batadv *)
            node_feature_find(n->topo.master, FEAT_BATADV);
        if (mesh && (mesh->attrs.mask & (1u << BAT_ROUTING_ALGO)) &&
            mesh->attrs.value[BAT_ROUTING_ALGO] == 0)
            return -EINVAL;
    }
    return 0;
}

void feature_batadv_save(struct node *n, FILE *out)
{
    const node_feature_type_t types[] = { FEAT_BATADV, FEAT_BATADV_HARDIF };
    for (unsigned t = 0; t < 2; t++) {
        const struct feat_batadv *f =
            (const struct feat_batadv *)node_feature_find(n, types[t]);
        if (!f)
            continue;
        fprintf(out, ", \"%s\": {", t ? "batadv-hardif" : "batadv");
        bool first = true;
        for (unsigned i = 0; i < BAT_OPTION_COUNT; i++) {
            if (!(f->attrs.mask & (1u << i)))
                continue;
            fprintf(out, "%s \"%s\": ", first ? "" : ",", options[i].name);
            first = false;
            uint32_t value = f->attrs.value[i];
            if (i == BAT_ROUTING_ALGO)
                fprintf(out, "\"%s\"", batadv_algo_name(value));
            else if (options[i].boolean)
                fputs(value ? "true" : "false", out);
            else
                fprintf(out, "%" PRIu32, value);
        }
        fputs(" }", out);
    }
}

const struct node_feature_ops feature_batadv_ops = {
    .type = FEAT_BATADV, .name = "batadv",
    .parse = mesh_parse, .validate = validate,
};
const struct node_feature_ops feature_batadv_hardif_ops = {
    .type = FEAT_BATADV_HARDIF, .name = "batadv-hardif",
    .parse = hardif_parse, .validate = validate,
};
