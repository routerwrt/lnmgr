#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_overlay.h"
#include "kernel/kernel_virtual.h"

static const char *const names[OV_COUNT] = {
    "id", "remote", "dstport", "ttl", "tos", "df", "flowlabel",
    "udpcsum", "udp6zerocsumtx", "udp6zerocsumrx",
    "local", "dev", "group", "learning", "ageing", "maxaddress", "srcport"
};
static const char *const df_names[] = {"unset", "set", "inherit"};

const char *feature_overlay_field_name(unsigned int field)
{
    return field < OV_COUNT ? names[field] : NULL;
}

const char *feature_overlay_df_name(uint32_t value)
{
    return value < ARRAY_SIZE(df_names) ? df_names[value] : NULL;
}

bool feature_overlay_kind(node_kind_t kind)
{
    return kind == KIND_LINK_VXLAN || kind == KIND_LINK_GENEVE;
}

const struct feat_overlay *feature_overlay_find(struct node *n)
{
    if (!feature_overlay_kind(n->kind))
        return NULL;
    return (const struct feat_overlay *)node_feature_find(n,
        n->kind == KIND_LINK_VXLAN ? FEAT_VXLAN : FEAT_GENEVE);
}

/* Parse a single family independent of JSON key order. */
static int endpoint(const char *js, const jsmntok_t *t, struct overlay_attrs *a,
                    unsigned int k)
{
    char buf[INET6_ADDRSTRLEN];
    uint8_t *dst = k == OV_LOCAL ? a->local : a->remote;
    if (k == OV_LOCAL && !jsoneq(js, t, "any"))
        return 0;
    if (t->type != JSMN_STRING || t->end <= t->start ||
        (size_t)(t->end - t->start) >= sizeof(buf))
        return -EINVAL;
    tok_strncpy(js, t, buf, sizeof(buf));
    int family;
    if (inet_pton(AF_INET, buf, dst) == 1) {
        family = AF_INET;
        bool multicast = (dst[0] & 0xf0) == 0xe0;
        if (multicast != (k == OV_GROUP) ||
            (k != OV_LOCAL && !memcmp(dst, (uint8_t[4]){0}, 4)) ||
            !memcmp(dst, (uint8_t[4]){255,255,255,255}, 4))
            return -EINVAL;
    } else {
        struct in6_addr ip;
        if (inet_pton(AF_INET6, buf, &ip) != 1 ||
            IN6_IS_ADDR_MULTICAST(&ip) != (k == OV_GROUP) ||
            IN6_IS_ADDR_V4MAPPED(&ip) || IN6_IS_ADDR_LOOPBACK(&ip) ||
            (k != OV_LOCAL && IN6_IS_ADDR_UNSPECIFIED(&ip)))
            return -EINVAL;
        family = AF_INET6;
        memcpy(dst, &ip, sizeof(ip));
    }
    if (a->family && a->family != family)
        return -EINVAL;
    a->family = family;
    return 0;
}

static bool linklocal(const uint8_t *ip)
{
    return ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80;
}

static int parse(const char *js, const jsmntok_t *toks, int *idx,
                 struct node_tmp *n, bool vxlan)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_overlay *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = vxlan ? FEAT_VXLAN : FEAT_GENEVE;
    struct overlay_attrs *a = &f->attrs;
    a->value[OV_PORT] = vxlan ? 4789 : 6081;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned int k;
        for (k = 0; k < (vxlan ? OV_COUNT : OV_LOCAL); k++)
            if (!jsoneq(js, key, names[k]))
                break;
        if (k == (vxlan ? OV_COUNT : OV_LOCAL) || (a->fields & OV_FIELD(k)))
            goto invalid;
        a->fields |= OV_FIELD(k);
        uint32_t v;
        int b;
        switch (k) {
        case OV_REMOTE: case OV_GROUP: case OV_LOCAL:
            if ((k != OV_LOCAL && (a->fields & OV_FIELD(OV_REMOTE)) &&
                                  (a->fields & OV_FIELD(OV_GROUP))) ||
                endpoint(js, val, a, k))
                goto invalid;
            break;
        case OV_DEV:
            if (val->type != JSMN_STRING || val->end <= val->start ||
                (size_t)(val->end - val->start) >= sizeof(f->dev))
                goto invalid;
            tok_strncpy(js, val, f->dev, sizeof(f->dev));
            if (!kernel_virtual_name_valid(f->dev))
                goto invalid;
            break;
        case OV_SRCPORT:
            if (val->type != JSMN_ARRAY || val->size != 2)
                goto invalid;
            for (unsigned int p = 0; p < 2; p++) {
                if (tok_uint32(js, &toks[i++], &v) || !v || v > 65535)
                    goto invalid;
                a->srcport[p] = v;
            }
            if (a->srcport[0] > a->srcport[1])
                goto invalid;
            break;
        case OV_DF:
            for (v = 0; v < ARRAY_SIZE(df_names); v++)
                if (!jsoneq(js, val, df_names[v]))
                    break;
            if (v == ARRAY_SIZE(df_names))
                goto invalid;
            a->value[k] = v;
            break;
        case OV_CSUM: case OV_ZERO_TX: case OV_ZERO_RX: case OV_LEARNING:
            if (tok_bool(js, val, &b))
                goto invalid;
            a->value[k] = b;
            break;
        default: {
            uint32_t max = k == OV_ID ? 0xffffffu : k == OV_PORT ? 65535u :
                           k == OV_LABEL ? 0xfffffu :
                           k == OV_TTL || k == OV_TOS ? 255u : UINT32_MAX;
            if ((k == OV_TTL || k == OV_TOS) && !jsoneq(js, val, "inherit"))
                v = k == OV_TTL ? OV_TTL_INHERIT : 1;
            else if (k == OV_TTL && !jsoneq(js, val, "auto"))
                v = 0;
            else if (tok_uint32(js, val, &v) || v > max || (k == OV_PORT && !v))
                goto invalid;
            a->value[k] = v;
            break;
        }
        }
    }
    if (!(a->fields & OV_FIELD(OV_ID)) ||
        !(a->fields & (OV_FIELD(OV_REMOTE) | OV_FIELD(OV_GROUP))) ||
        ((a->fields & OV_FIELD(OV_GROUP)) && !f->dev[0]) ||
        !memcmp(a->remote, a->local, sizeof(a->remote)) ||
        (a->family == AF_INET6 ?
         ((linklocal(a->local) || linklocal(a->remote)) && !f->dev[0]) ||
         (a->fields & OV_FIELD(OV_CSUM)) :
         (a->fields & (OV_FIELD(OV_LABEL) | OV_FIELD(OV_ZERO_TX) | OV_FIELD(OV_ZERO_RX)))))
        goto invalid;
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int vxlan_parse(const char *js, const jsmntok_t *toks, int *idx, struct node_tmp *n)
{
    return parse(js, toks, idx, n, true);
}

static int geneve_parse(const char *js, const jsmntok_t *toks, int *idx, struct node_tmp *n)
{
    return parse(js, toks, idx, n, false);
}

static int validate(struct graph *g, struct node *n, struct node_feature *base)
{
    (void)g;
    const struct feat_overlay *f = (const struct feat_overlay *)base;
    if (n->kind != (base->type == FEAT_VXLAN ? KIND_LINK_VXLAN : KIND_LINK_GENEVE) ||
        node_feature_find(n, base->type) != base ||
        (f->dev[0] && !strcmp(n->id, f->dev)))
        return FAIL_TOPOLOGY;
    return 0;
}

static int resolve(struct graph *g, struct node *n, struct node_feature *base)
{
    (void)n;
    struct feat_overlay *f = (struct feat_overlay *)base;
    if (!f->dev[0])
        return 0;
    f->dev_node = graph_find_node(g, f->dev);
    return f->dev_node && (f->dev_node->type == NODE_LINK ||
                          f->dev_node->type == NODE_L2_AGGREGATE) ? 0 : FAIL_TOPOLOGY;
}

int feature_overlay_validate_node(struct node *n)
{
    return feature_overlay_kind(n->kind) &&
        (!kernel_virtual_name_valid(n->id) ||
         (n->enabled && n->auto_up && !feature_overlay_find(n))) ? -EINVAL : 0;
}

const struct node_feature_ops feature_vxlan_ops = {
    .type = FEAT_VXLAN, .name = "vxlan", .parse = vxlan_parse,
    .validate = validate, .resolve = resolve,
};
const struct node_feature_ops feature_geneve_ops = {
    .type = FEAT_GENEVE, .name = "geneve", .parse = geneve_parse,
    .validate = validate, .resolve = resolve,
};

void feature_overlay_save(struct node *n, FILE *out)
{
    const struct feat_overlay *f = feature_overlay_find(n);
    if (!f)
        return;
    const struct overlay_attrs *a = &f->attrs;
    fprintf(out, ", \"%s\": {", node_kind_lookup(n->kind)->name);
    bool first = true;
    for (unsigned int k = 0; k < OV_COUNT; k++) {
        if (!(a->fields & OV_FIELD(k)))
            continue;
        fprintf(out, "%s \"%s\": ", first ? "" : ",", names[k]);
        first = false;
        uint32_t v = a->value[k];
        switch (k) {
        case OV_REMOTE: case OV_GROUP: case OV_LOCAL: {
            char buf[INET6_ADDRSTRLEN];
            fprintf(out, "\"%s\"", inet_ntop(a->family,
                    k == OV_LOCAL ? a->local : a->remote, buf, sizeof(buf)));
            break;
        }
        case OV_DEV: fprintf(out, "\"%s\"", f->dev); break;
        case OV_SRCPORT: fprintf(out, "[%u,%u]", (unsigned)a->srcport[0], (unsigned)a->srcport[1]); break;
        case OV_DF: fprintf(out, "\"%s\"", df_names[v]); break;
        case OV_CSUM: case OV_ZERO_TX: case OV_ZERO_RX: case OV_LEARNING:
            fprintf(out, "%s", v ? "true" : "false"); break;
        default:
            if ((k == OV_TTL && v == OV_TTL_INHERIT) || (k == OV_TOS && v == 1))
                fprintf(out, "\"inherit\"");
            else
                fprintf(out, "%u", v);
            break;
        }
    }
    fprintf(out, " }");
}
