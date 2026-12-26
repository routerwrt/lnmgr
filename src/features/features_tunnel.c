#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_tunnel.h"
#include "kernel/kernel_virtual.h"

enum field {
    LOCAL, REMOTE, DEV, TTL, TOS, PMTUDISC,
    KEY, IKEY, OKEY, CSUM, ICSUM, OCSUM, SEQ, ISEQ, OSEQ,
};
static const char *const names[] = {
    "local", "remote", "dev", "ttl", "tos", "pmtudisc",
    "key", "ikey", "okey", "csum", "icsum", "ocsum", "seq", "iseq", "oseq",
};

#define FIELD(x) (1u << (x))

bool feature_tunnel_kind(node_kind_t kind)
{
    return kind == KIND_LINK_GRE || kind == KIND_LINK_GRETAP ||
           kind == KIND_LINK_IPIP || kind == KIND_LINK_SIT;
}

static bool gre_kind(node_kind_t kind)
{
    return kind == KIND_LINK_GRE || kind == KIND_LINK_GRETAP;
}

static int uint_value(const char *js, const jsmntok_t *t, uint32_t *value)
{
    uint32_t v = 0;
    if (t->type != JSMN_PRIMITIVE || t->start >= t->end)
        return -EINVAL;
    for (int i = t->start; i < t->end; i++) {
        unsigned int d = (unsigned int)(js[i] - '0');
        if (d > 9 || v > (UINT32_MAX - d) / 10u)
            return -EINVAL;
        v = v * 10u + d;
    }
    *value = v;
    return 0;
}

static int ipv4_value(const char *js, const jsmntok_t *t, uint32_t *value)
{
    char buf[INET_ADDRSTRLEN];
    if (t->type != JSMN_STRING || t->end <= t->start ||
        (size_t)(t->end - t->start) >= sizeof(buf))
        return -EINVAL;
    tok_strncpy(js, t, buf, sizeof(buf));
    return inet_pton(AF_INET, buf, value) == 1 ? 0 : -EINVAL;
}

/* The initial implementation is for fixed unicast endpoint tunnels. */
static bool unicast(uint32_t addr)
{
    uint32_t host = ntohl(addr);
    return host && host != UINT32_MAX && (host >> 28) != 14;
}

static int parse(const char *js, const jsmntok_t *toks,
                 int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_tunnel *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_TUNNEL;
    f->attrs.pmtudisc = 1;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned int k;
        for (k = 0; k < ARRAY_SIZE(names); k++)
            if (!jsoneq(js, key, names[k]))
                break;
        if (k == ARRAY_SIZE(names) || (f->fields & FIELD(k)))
            goto invalid;
        f->fields |= FIELD(k);
        uint32_t v;
        int b;
        switch (k) {
        case LOCAL:
        case REMOTE:
            if (k == LOCAL && !jsoneq(js, val, "any"))
                break;
            if (ipv4_value(js, val, k == LOCAL ? &f->attrs.local : &f->attrs.remote))
                goto invalid;
            break;
        case DEV:
            if (val->type != JSMN_STRING || val->end <= val->start ||
                (size_t)(val->end - val->start) >= sizeof(f->dev))
                goto invalid;
            tok_strncpy(js, val, f->dev, sizeof(f->dev));
            if (!kernel_virtual_name_valid(f->dev))
                goto invalid;
            break;
        case TTL:
        case TOS:
            if (!jsoneq(js, val, "inherit"))
                v = k == TTL ? 0 : 1;
            else if (uint_value(js, val, &v) || v > 255)
                goto invalid;
            if (k == TTL)
                f->attrs.ttl = v;
            else
                f->attrs.tos = v;
            break;
        case PMTUDISC:
            if (tok_bool(js, val, &b))
                goto invalid;
            f->attrs.pmtudisc = b;
            break;
        case KEY: case IKEY: case OKEY:
            if (uint_value(js, val, &v)) {
                if (ipv4_value(js, val, &v))
                    goto invalid;
                v = ntohl(v);
            }
            if (k != OKEY) {
                f->attrs.ikey = v;
                f->attrs.iflags |= TUN_GRE_KEY;
            }
            if (k != IKEY) {
                f->attrs.okey = v;
                f->attrs.oflags |= TUN_GRE_KEY;
            }
            break;
        default: {
            if (tok_bool(js, val, &b))
                goto invalid;
            uint16_t flag = k <= OCSUM ? TUN_GRE_CSUM : TUN_GRE_SEQ;
            if (b && k != OCSUM && k != OSEQ)
                f->attrs.iflags |= flag;
            if (b && k != ICSUM && k != ISEQ)
                f->attrs.oflags |= flag;
            break;
        }
        }
    }
    if (!unicast(f->attrs.remote) ||
        (f->attrs.local && !unicast(f->attrs.local)) ||
        (f->attrs.local && f->attrs.local == f->attrs.remote) ||
        (f->attrs.ttl && !f->attrs.pmtudisc) ||
        ((f->fields & FIELD(KEY)) && (f->fields & (FIELD(IKEY) | FIELD(OKEY)))) ||
        ((f->fields & FIELD(CSUM)) && (f->fields & (FIELD(ICSUM) | FIELD(OCSUM)))) ||
        ((f->fields & FIELD(SEQ)) && (f->fields & (FIELD(ISEQ) | FIELD(OSEQ)))))
        goto invalid;
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int validate(struct graph *g, struct node *n, struct node_feature *base)
{
    (void)g;
    const struct feat_tunnel *f = (const struct feat_tunnel *)base;
    if (!feature_tunnel_kind(n->kind) || node_feature_find(n, FEAT_TUNNEL) != base ||
        (!gre_kind(n->kind) && (f->fields & ~((1u << KEY) - 1))) ||
        (f->dev[0] && !strcmp(n->id, f->dev)))
        return FAIL_TOPOLOGY;
    return 0;
}

static int resolve(struct graph *g, struct node *n, struct node_feature *base)
{
    (void)n;
    struct feat_tunnel *f = (struct feat_tunnel *)base;
    if (!f->dev[0])
        return 0;
    f->dev_node = graph_find_node(g, f->dev);
    return f->dev_node && (f->dev_node->type == NODE_LINK ||
                          f->dev_node->type == NODE_L2_AGGREGATE) ? 0 : FAIL_TOPOLOGY;
}

int feature_tunnel_validate_node(struct node *n)
{
    if (!feature_tunnel_kind(n->kind))
        return 0;
    if (!kernel_virtual_name_valid(n->id) ||
        (n->enabled && n->auto_up && !node_feature_find(n, FEAT_TUNNEL)) ||
        (n->kind != KIND_LINK_GRETAP && node_feature_find(n, FEAT_LINK_ADDRESS)))
        return -EINVAL;
    return 0;
}

const struct node_feature_ops feature_tunnel_ops = {
    .type = FEAT_TUNNEL, .name = "tunnel",
    .parse = parse, .validate = validate, .resolve = resolve,
};

void feature_tunnel_save(struct node *n, int fd)
{
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    if (!f)
        return;
    dprintf(fd, ", \"tunnel\": {");
    bool first = true;
    for (unsigned int k = 0; k < ARRAY_SIZE(names); k++) {
        if (!(f->fields & FIELD(k)))
            continue;
        dprintf(fd, "%s \"%s\": ", first ? "" : ",", names[k]);
        first = false;
        switch (k) {
        case LOCAL: case REMOTE: {
            char buf[INET_ADDRSTRLEN];
            uint32_t addr = k == LOCAL ? f->attrs.local : f->attrs.remote;
            dprintf(fd, "\"%s\"", inet_ntop(AF_INET, &addr, buf, sizeof(buf)));
            break;
        }
        case DEV:
            dprintf(fd, "\"%s\"", f->dev);
            break;
        case TTL: case TOS: {
            unsigned int v = k == TTL ? f->attrs.ttl : f->attrs.tos;
            if (v == (k == TTL ? 0u : 1u))
                dprintf(fd, "\"inherit\"");
            else
                dprintf(fd, "%u", v);
            break;
        }
        case KEY: case IKEY: case OKEY:
            dprintf(fd, "%u", k == OKEY ? f->attrs.okey : f->attrs.ikey);
            break;
        case PMTUDISC:
            dprintf(fd, "%s", f->attrs.pmtudisc ? "true" : "false");
            break;
        default: {
            uint16_t flag = k <= OCSUM ? TUN_GRE_CSUM : TUN_GRE_SEQ;
            uint16_t flags = k == OCSUM || k == OSEQ ? f->attrs.oflags : f->attrs.iflags;
            dprintf(fd, "%s", flags & flag ? "true" : "false");
            break;
        }
        }
    }
    dprintf(fd, " }");
}
