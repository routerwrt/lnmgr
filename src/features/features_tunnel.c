#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <linux/ip6_tunnel.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_tunnel.h"
#include "kernel/kernel_virtual.h"

enum field {
    LOCAL, REMOTE, DEV, TTL, TOS, PMTUDISC,
    KEY, IKEY, OKEY, CSUM, ICSUM, OCSUM, SEQ, ISEQ, OSEQ,
    HOPLIMIT, TCLASS, FLOWLABEL, ENCAPLIMIT, MODE, FWMARK,
};
static const char *const names[] = {
    "local", "remote", "dev", "ttl", "tos", "pmtudisc",
    "key", "ikey", "okey", "csum", "icsum", "ocsum", "seq", "iseq", "oseq",
    "hoplimit", "tclass", "flowlabel", "encaplimit", "mode", "fwmark",
};

#define FIELD(x) (1u << (x))

bool feature_vti_kind(node_kind_t kind)
{
    return kind == KIND_LINK_VTI || kind == KIND_LINK_VTI6;
}

bool feature_tunnel6_kind(node_kind_t kind)
{
    return kind == KIND_LINK_IP6GRE || kind == KIND_LINK_IP6GRETAP ||
           kind == KIND_LINK_IP6TNL || kind == KIND_LINK_VTI6;
}

bool feature_tunnel_kind(node_kind_t kind)
{
    return kind == KIND_LINK_GRE || kind == KIND_LINK_GRETAP ||
           kind == KIND_LINK_IPIP || kind == KIND_LINK_SIT ||
           feature_tunnel6_kind(kind) || feature_vti_kind(kind);
}

static bool gre_kind(node_kind_t kind)
{
    return kind == KIND_LINK_GRE || kind == KIND_LINK_GRETAP ||
           kind == KIND_LINK_IP6GRE || kind == KIND_LINK_IP6GRETAP;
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

/* Accept either address family without depending on JSON member order.
 * Validate the inferred family against the node kind after parsing. */
static int endpoint(const char *js, const jsmntok_t *t,
                    struct feat_tunnel *f, bool local)
{
    char buf[INET6_ADDRSTRLEN];
    if (!jsoneq(js, t, "any")) {
        if (!local)
            f->remote_any = true;
        return 0;
    }
    if (t->type != JSMN_STRING || t->end <= t->start ||
        (size_t)(t->end - t->start) >= sizeof(buf))
        return -EINVAL;
    tok_strncpy(js, t, buf, sizeof(buf));
    if (inet_pton(AF_INET, buf, local ? &f->attrs.local : &f->attrs.remote) == 1) {
        if (f->family && f->family != AF_INET)
            return -EINVAL;
        f->family = AF_INET;
    } else {
        struct in6_addr a;
        if (inet_pton(AF_INET6, buf, &a) != 1 ||
            (f->family && f->family != AF_INET6) ||
            IN6_IS_ADDR_MULTICAST(&a) || IN6_IS_ADDR_LOOPBACK(&a) ||
            IN6_IS_ADDR_V4MAPPED(&a))
            return -EINVAL;
        memcpy(local ? f->ip6.local : f->ip6.remote, &a, sizeof(a));
        f->family = AF_INET6;
    }
    return 0;
}

static bool linklocal6(const uint8_t *a)
{
    return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

static const char *mode_name(uint8_t proto)
{
    return proto == IPPROTO_IPIP ? "ipip6" :
           proto == IPPROTO_IPV6 ? "ip6ip6" : "any";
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
    f->ip6.hoplimit = 64;
    f->ip6.encaplimit = IPV6_DEFAULT_TNL_ENCAP_LIMIT;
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
            if (endpoint(js, val, f, k == LOCAL))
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
            else if (tok_uint32(js, val, &v) || v > 255)
                goto invalid;
            if (k == TTL)
                f->attrs.ttl = v;
            else
                f->attrs.tos = v;
            break;
        case HOPLIMIT:
            if (!jsoneq(js, val, "inherit"))
                v = 0;
            else if (tok_uint32(js, val, &v) || v > 255)
                goto invalid;
            f->ip6.hoplimit = v;
            break;
        case TCLASS:
        case FLOWLABEL:
            if (!jsoneq(js, val, "inherit")) {
                f->ip6.flags |= k == TCLASS ? IP6_TNL_F_USE_ORIG_TCLASS :
                                             IP6_TNL_F_USE_ORIG_FLOWLABEL;
            } else {
                if (tok_uint32(js, val, &v) || v > (k == TCLASS ? 255u : 0xfffffu))
                    goto invalid;
                f->ip6.flowinfo |= k == TCLASS ? v << 20 : v;
            }
            break;
        case ENCAPLIMIT:
            if (!jsoneq(js, val, "none"))
                f->ip6.flags |= IP6_TNL_F_IGN_ENCAP_LIMIT;
            else {
                if (tok_uint32(js, val, &v) || v > 255)
                    goto invalid;
                f->ip6.encaplimit = v;
            }
            break;
        case MODE:
            if (!jsoneq(js, val, "ipip6"))
                f->ip6.proto = IPPROTO_IPIP;
            else if (!jsoneq(js, val, "ip6ip6"))
                f->ip6.proto = IPPROTO_IPV6;
            else if (jsoneq(js, val, "any"))
                goto invalid;
            break;
        case PMTUDISC:
            if (tok_bool(js, val, &b))
                goto invalid;
            f->attrs.pmtudisc = b;
            break;
        case FWMARK:
            if (tok_uint32(js, val, &f->attrs.fwmark))
                goto invalid;
            break;
        case KEY: case IKEY: case OKEY:
            if (tok_uint32(js, val, &v)) {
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
    if (((f->fields & FIELD(KEY)) && (f->fields & (FIELD(IKEY) | FIELD(OKEY)))) ||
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
    struct feat_tunnel *f = (struct feat_tunnel *)base;
    bool vti = feature_vti_kind(n->kind);
    bool ipv6 = feature_tunnel6_kind(n->kind);
    int family = ipv6 ? AF_INET6 : AF_INET;
    if (!feature_tunnel_kind(n->kind) || node_feature_find(n, FEAT_TUNNEL) != base ||
        (f->family && f->family != family) ||
        (f->dev[0] && !strcmp(n->id, f->dev)))
        return FAIL_TOPOLOGY;
    if (vti) {
        const uint32_t allowed = FIELD(LOCAL) | FIELD(REMOTE) | FIELD(DEV) |
            FIELD(KEY) | FIELD(IKEY) | FIELD(OKEY) | FIELD(FWMARK);
        if ((f->fields & ~allowed) ||
            (!ipv6 && ((f->attrs.local && !unicast(f->attrs.local)) ||
                       (f->attrs.remote && !unicast(f->attrs.remote)))) ||
            (ipv6 && (linklocal6(f->ip6.local) || linklocal6(f->ip6.remote)) && !f->dev[0]))
            return FAIL_TOPOLOGY;
        f->family = family;
    } else {
        if (!(f->fields & FIELD(REMOTE)) || f->remote_any ||
            (f->fields & FIELD(FWMARK)) ||
            (ipv6 ?
             (!memcmp(f->ip6.remote, (const uint8_t[16]){0}, 16) ||
              !memcmp(f->ip6.local, f->ip6.remote, sizeof(f->ip6.local)) ||
              ((linklocal6(f->ip6.local) || linklocal6(f->ip6.remote)) && !f->dev[0]) ||
              (f->fields & (FIELD(TTL) | FIELD(TOS) | FIELD(PMTUDISC)))) :
             (!unicast(f->attrs.remote) ||
              (f->attrs.local && !unicast(f->attrs.local)) ||
              (f->attrs.local && f->attrs.local == f->attrs.remote) ||
              (f->attrs.ttl && !f->attrs.pmtudisc) ||
              (f->fields & ~((1u << HOPLIMIT) - 1)))) ||
            (!gre_kind(n->kind) && (f->fields & ((1u << HOPLIMIT) - (1u << KEY)))) ||
            (n->kind != KIND_LINK_IP6TNL && (f->fields & FIELD(MODE))))
            return FAIL_TOPOLOGY;
    }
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
    if (n->kind == KIND_LINK_XFRM)
        return (!kernel_virtual_name_valid(n->id) ||
                (n->enabled && n->auto_up && !node_feature_find(n, FEAT_XFRM)) ||
                node_feature_find(n, FEAT_LINK_ADDRESS)) ? -EINVAL : 0;
    if (!feature_tunnel_kind(n->kind))
        return 0;
    if (!kernel_virtual_name_valid(n->id) ||
        (n->enabled && n->auto_up && !node_feature_find(n, FEAT_TUNNEL)) ||
        (n->kind != KIND_LINK_GRETAP && n->kind != KIND_LINK_IP6GRETAP &&
         node_feature_find(n, FEAT_LINK_ADDRESS)))
        return -EINVAL;
    return 0;
}

const struct node_feature_ops feature_tunnel_ops = {
    .type = FEAT_TUNNEL, .name = "tunnel",
    .parse = parse, .validate = validate, .resolve = resolve,
};

void feature_tunnel_save(struct node *n, FILE *out)
{
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    if (!f)
        return;
    fprintf(out, ", \"tunnel\": {");
    bool first = true;
    for (unsigned int k = 0; k < ARRAY_SIZE(names); k++) {
        if (!(f->fields & FIELD(k)))
            continue;
        fprintf(out, "%s \"%s\": ", first ? "" : ",", names[k]);
        first = false;
        switch (k) {
        case LOCAL: case REMOTE: {
            char buf[INET6_ADDRSTRLEN];
            const void *addr = f->family == AF_INET6 ?
                (const void *)(k == LOCAL ? f->ip6.local : f->ip6.remote) :
                (const void *)(k == LOCAL ? &f->attrs.local : &f->attrs.remote);
            fprintf(out, "\"%s\"", inet_ntop(f->family, addr, buf, sizeof(buf)));
            break;
        }
        case DEV:
            fprintf(out, "\"%s\"", f->dev);
            break;
        case TTL: case TOS: {
            unsigned int v = k == TTL ? f->attrs.ttl : f->attrs.tos;
            if (v == (k == TTL ? 0u : 1u))
                fprintf(out, "\"inherit\"");
            else
                fprintf(out, "%u", v);
            break;
        }
        case HOPLIMIT:
            if (!f->ip6.hoplimit)
                fprintf(out, "\"inherit\"");
            else
                fprintf(out, "%u", (unsigned int)f->ip6.hoplimit);
            break;
        case TCLASS: case FLOWLABEL:
            if (f->ip6.flags & (k == TCLASS ? IP6_TNL_F_USE_ORIG_TCLASS :
                                              IP6_TNL_F_USE_ORIG_FLOWLABEL))
                fprintf(out, "\"inherit\"");
            else
                fprintf(out, "%u", k == TCLASS ? f->ip6.flowinfo >> 20 :
                                               f->ip6.flowinfo & 0xfffffu);
            break;
        case ENCAPLIMIT:
            if (f->ip6.flags & IP6_TNL_F_IGN_ENCAP_LIMIT)
                fprintf(out, "\"none\"");
            else
                fprintf(out, "%u", (unsigned int)f->ip6.encaplimit);
            break;
        case MODE:
            fprintf(out, "\"%s\"", mode_name(f->ip6.proto));
            break;
        case KEY: case IKEY: case OKEY:
            fprintf(out, "%u", k == OKEY ? f->attrs.okey : f->attrs.ikey);
            break;
        case FWMARK:
            fprintf(out, "%u", f->attrs.fwmark);
            break;
        case PMTUDISC:
            fprintf(out, "%s", f->attrs.pmtudisc ? "true" : "false");
            break;
        default: {
            uint16_t flag = k <= OCSUM ? TUN_GRE_CSUM : TUN_GRE_SEQ;
            uint16_t flags = k == OCSUM || k == OSEQ ? f->attrs.oflags : f->attrs.iflags;
            fprintf(out, "%s", flags & flag ? "true" : "false");
            break;
        }
        }
    }
    fprintf(out, " }");
}

static int xfrm_parse(const char *js, const jsmntok_t *toks,
                      int *idx, struct node_tmp *n)
{
    const jsmntok_t *obj = &toks[*idx];
    if (obj->type != JSMN_OBJECT)
        return -EINVAL;
    struct feat_xfrm *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_XFRM;
    unsigned int seen = 0;
    int i = *idx + 1;
    for (int j = 0; j < obj->size; j++) {
        const jsmntok_t *key = &toks[i++], *val = &toks[i++];
        unsigned int bit;
        int b;
        if (!jsoneq(js, key, "if_id")) {
            bit = 1;
            if (tok_uint32(js, val, &f->if_id) || !f->if_id)
                goto invalid;
        } else if (!jsoneq(js, key, "dev")) {
            bit = 2;
            if (val->type != JSMN_STRING || val->end <= val->start ||
                (size_t)(val->end - val->start) >= sizeof(f->dev))
                goto invalid;
            tok_strncpy(js, val, f->dev, sizeof(f->dev));
            if (!kernel_virtual_name_valid(f->dev))
                goto invalid;
        } else if (!jsoneq(js, key, "external")) {
            bit = 4;
            if (tok_bool(js, val, &b))
                goto invalid;
            f->external = b;
            f->external_set = true;
        } else {
            goto invalid;
        }
        if (seen & bit)
            goto invalid;
        seen |= bit;
    }
    if (f->external ? (f->if_id || f->dev[0]) : !f->if_id)
        goto invalid;
    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;
invalid:
    free(f);
    return -EINVAL;
}

static int xfrm_validate(struct graph *g, struct node *n,
                         struct node_feature *base)
{
    (void)g;
    const struct feat_xfrm *f = (const struct feat_xfrm *)base;
    return n->kind == KIND_LINK_XFRM && node_feature_find(n, FEAT_XFRM) == base &&
           (!f->dev[0] || strcmp(n->id, f->dev)) ? 0 : FAIL_TOPOLOGY;
}

static int xfrm_resolve(struct graph *g, struct node *n,
                        struct node_feature *base)
{
    (void)n;
    struct feat_xfrm *f = (struct feat_xfrm *)base;
    if (!f->dev[0])
        return 0;
    f->dev_node = graph_find_node(g, f->dev);
    return f->dev_node && (f->dev_node->type == NODE_LINK ||
                          f->dev_node->type == NODE_L2_AGGREGATE) ? 0 : FAIL_TOPOLOGY;
}

const struct node_feature_ops feature_xfrm_ops = {
    .type = FEAT_XFRM, .name = "xfrm",
    .parse = xfrm_parse, .validate = xfrm_validate, .resolve = xfrm_resolve,
};

void feature_xfrm_save(struct node *n, FILE *out)
{
    const struct feat_xfrm *f = (const struct feat_xfrm *)node_feature_find(n, FEAT_XFRM);
    if (!f)
        return;
    if (f->external) {
        fprintf(out, ", \"xfrm\": { \"external\": true }");
        return;
    }
    fprintf(out, ", \"xfrm\": { \"if_id\": %u", f->if_id);
    if (f->dev[0])
        fprintf(out, ", \"dev\": \"%s\"", f->dev);
    if (f->external_set)
        fprintf(out, ", \"external\": false");
    fprintf(out, " }");
}
