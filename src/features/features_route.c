#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_route.h"

static bool network_prefix(const struct ip_address *addr)
{
    unsigned int bits = addr->prefixlen;
    size_t bytes = addr->family == AF_INET ? 4 : 16;
    for (size_t i = 0; i < bytes; i++) {
        unsigned int mask = bits >= 8 ? 0xffu : (0xffu << (8 - bits)) & 0xffu;
        if (addr->bytes[i] & ~mask)
            return false;
        bits = bits >= 8 ? bits - 8 : 0;
    }
    return true;
}

static int route_u32(const char *js, const jsmntok_t *t, uint32_t *value)
{
    if (t->type != JSMN_PRIMITIVE || t->start >= t->end)
        return -EINVAL;
    uint32_t n = 0;
    for (int i = t->start; i < t->end; i++) {
        if (js[i] < '0' || js[i] > '9')
            return -EINVAL;
        unsigned int digit = js[i] - '0';
        if (n > (UINT32_MAX - digit) / 10u)
            return -EINVAL;
        n = n * 10u + digit;
    }
    *value = n;
    return 0;
}

static int route_literal(const char *js, const jsmntok_t *v,
                         struct ip_address *ip)
{
    char text[INET6_ADDRSTRLEN];
    static const uint8_t zero[16];
    if (v->type != JSMN_STRING || (size_t)(v->end - v->start) >= sizeof(text))
        return -EINVAL;
    tok_strncpy(js, v, text, sizeof(text));
    if (strchr(text, '/') || ip_address_parse(text, ip, false) ||
        !memcmp(ip->bytes, zero, sizeof(zero)))
        return -EINVAL;
    return 0;
}

static int route_parse(const char *js, const jsmntok_t *toks,
                       int *idx, struct ip_route *r, bool *all_tables_explicit)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;

    bool have_dst = false, is_default = false, have_metric = false;
    bool have_table = false, have_onlink = false;
    struct ip_address gw = {0}, src = {0};
    r->table = RT_TABLE_MAIN;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *k = &toks[i++];
        const jsmntok_t *v = &toks[i];
        if (jsoneq(js, k, "dst") == 0) {
            if (have_dst || v->type != JSMN_STRING)
                return -EINVAL;
            have_dst = true;
            is_default = jsoneq(js, v, "default") == 0;
            if (!is_default) {
                char text[IP_ADDRESS_TEXT_SIZE];
                if ((size_t)(v->end - v->start) >= sizeof(text))
                    return -EINVAL;
                tok_strncpy(js, v, text, sizeof(text));
                if (ip_address_parse(text, &r->dst, false) ||
                    !network_prefix(&r->dst))
                    return -EINVAL;
            }
        } else if (jsoneq(js, k, "via") == 0) {
            if (r->has_via || route_literal(js, v, &gw))
                return -EINVAL;
            r->has_via = true;
            memcpy(r->via, gw.bytes, sizeof(r->via));
        } else if (jsoneq(js, k, "metric") == 0) {
            if (have_metric || route_u32(js, v, &r->metric))
                return -EINVAL;
            have_metric = true;
        } else if (jsoneq(js, k, "table") == 0) {
            if (have_table || route_u32(js, v, &r->table) || !r->table)
                return -EINVAL;
            have_table = true;
        } else if (jsoneq(js, k, "src") == 0) {
            if (r->has_src || route_literal(js, v, &src))
                return -EINVAL;
            r->has_src = true;
            memcpy(r->src, src.bytes, sizeof(r->src));
        } else if (jsoneq(js, k, "onlink") == 0) {
            int value;
            if (have_onlink || tok_bool(js, v, &value) < 0)
                return -EINVAL;
            have_onlink = true;
            r->onlink = value;
        } else {
            return -EINVAL;
        }
        i = tok_skip(toks, i);
    }
    if (!have_dst || (is_default && !r->has_via))
        return -EINVAL;
    if (is_default)
        r->dst.family = gw.family; /* zero prefix and network */
    if ((r->has_via && r->dst.family != gw.family) ||
        (r->has_src && r->dst.family != src.family) ||
        (r->onlink && !r->has_via))
        return -EINVAL;
    /* Linux treats an IPv6 priority of zero as the user-route default. */
    if (r->dst.family == AF_INET6 && !r->metric)
        r->metric = LNMGR_IPV6_ROUTE_METRIC_DEFAULT;
    *all_tables_explicit &= have_table;
    *idx = i;
    return 0;
}

static int routes_parse(const char *js, const jsmntok_t *toks,
                        int *idx, struct node_tmp *n)
{
    const jsmntok_t *a = &toks[*idx];
    if (a->type != JSMN_ARRAY || a->size < 0)
        return -EINVAL;
    struct feat_routes *f = calloc(1, sizeof(*f) +
                                     a->size * sizeof(f->routes[0]));
    if (!f)
        return -ENOMEM;

    f->base.type = FEAT_ROUTES;
    f->count = a->size;
    f->all_tables_explicit = true;
    int i = *idx + 1;
    for (unsigned int j = 0; j < f->count; j++) {
        struct ip_route *r = &f->routes[j];
        if (route_parse(js, toks, &i, r, &f->all_tables_explicit))
            goto invalid;
        /* This basic API does not express ECMP. Distinct metrics are
         * allowed, but duplicate destinations at one metric in the same table are not. */
        for (unsigned int k = 0; k < j; k++) {
            const struct ip_route *old = &f->routes[k];
            if (old->table == r->table && old->metric == r->metric &&
                !memcmp(&old->dst, &r->dst, sizeof(r->dst)))
                goto invalid;
        }
    }
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int routes_validate(struct graph *g, struct node *n,
                           struct node_feature *f)
{
    (void)g;
    if (node_feature_find(n, FEAT_ROUTES) != f ||
        (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE))
        return FAIL_TOPOLOGY;
    return 0;
}

const struct node_feature_ops feature_route_ops = {
    .type = FEAT_ROUTES,
    .name = "routes",
    .parse = routes_parse,
    .validate = routes_validate,
};
