#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <linux/rtnetlink.h>
#include <linux/if_tunnel.h>

/* Internal kernel capability bits, not tunnel configuration. */
#define TUN6_CAP_MASK 0x70000u

#include "kernel/kernel_link.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_tunnel.h"

static struct rtattr *put(struct nlmsghdr *nh, uint16_t type,
                          const void *value, size_t len)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), value, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}

static void end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}

static const struct rtattr *find(const struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}

static const struct rtattr *nested(const struct rtattr *a, unsigned int type)
{
    return a ? find(RTA_DATA(a), RTA_PAYLOAD(a), type) : NULL;
}

static bool matches(const struct rtattr *a, const void *value, size_t len)
{
    return a && RTA_PAYLOAD(a) == len && (!len || !memcmp(RTA_DATA(a), value, len));
}

static bool zero_or_missing(const struct rtattr *a)
{
    if (!a)
        return true;
    /* Flag attributes with length zero are enabled, not zero-valued. */
    if (!RTA_PAYLOAD(a))
        return false;
    const uint8_t *p = RTA_DATA(a);
    for (size_t i = 0; i < RTA_PAYLOAD(a); i++)
        if (p[i])
            return false;
    return true;
}

struct field {
    uint16_t type;
    uint8_t size;
    const void *value;
};

/* VTI keys are always marks, not conditional GRE key flags. XFRM
 * metadata mode is an NLA_FLAG, and its interface ID is host order. */
static int parse_ipsec(const struct rtattr *data, struct tunnel_observation *obs)
{
    bool xfrm = obs->kind == KIND_LINK_XFRM;
    bool ipv6 = obs->kind == KIND_LINK_VTI6;
    struct tunnel_attrs *a = &obs->attrs;
    const struct {
        unsigned int type;
        size_t size;
        void *value;
    } fields[] = {
        [TUN_DEV] = {xfrm ? IFLA_XFRM_LINK : IFLA_VTI_LINK,
                     sizeof(obs->dev_ifindex), &obs->dev_ifindex},
        [TUN_LOCAL] = {IFLA_VTI_LOCAL, ipv6 ? 16 : 4,
                       ipv6 ? (void *)obs->ip6.local : (void *)&a->local},
        [TUN_REMOTE] = {IFLA_VTI_REMOTE, ipv6 ? 16 : 4,
                        ipv6 ? (void *)obs->ip6.remote : (void *)&a->remote},
        [TUN_IKEY] = {IFLA_VTI_IKEY, sizeof(a->ikey), &a->ikey},
        [TUN_OKEY] = {IFLA_VTI_OKEY, sizeof(a->okey), &a->okey},
        [TUN_FWMARK] = {IFLA_VTI_FWMARK, sizeof(a->fwmark), &a->fwmark},
        [TUN_IF_ID] = {IFLA_XFRM_IF_ID, sizeof(obs->if_id), &obs->if_id},
    };
    int len = RTA_PAYLOAD(data);
    for (const struct rtattr *r = RTA_DATA(data); RTA_OK(r, len); r = RTA_NEXT(r, len)) {
        unsigned int type = r->rta_type & NLA_TYPE_MASK;
        if (xfrm && type == IFLA_XFRM_COLLECT_METADATA) {
            if (RTA_PAYLOAD(r))
                return -EPROTO;
            obs->external = true;
            continue;
        }
        for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
            if (!fields[i].type ||
                (xfrm ? i != TUN_DEV && i != TUN_IF_ID : i == TUN_IF_ID) ||
                type != fields[i].type)
                continue;
            if (RTA_PAYLOAD(r) != fields[i].size)
                return -EPROTO;
            memcpy(fields[i].value, RTA_DATA(r), fields[i].size);
            obs->mask |= 1u << i;
            break;
        }
    }
    if (len)
        return -EPROTO;
    a->ikey = ntohl(a->ikey);
    a->okey = ntohl(a->okey);
    return 0;
}

/* Decode the actual kernel kind, even for an unconfigured/generic node.
 * The two UAPI families share semantics but not attribute numbers. */
int kernel_tunnel_parse_linkinfo(const struct rtattr *info,
                                struct tunnel_observation *obs)
{
    memset(obs, 0, sizeof(*obs));
    const struct rtattr *type = nested(info, IFLA_INFO_KIND);
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    static const node_kind_t kinds[] = {
        KIND_LINK_GRE, KIND_LINK_GRETAP, KIND_LINK_IPIP, KIND_LINK_SIT,
        KIND_LINK_IP6GRE, KIND_LINK_IP6GRETAP, KIND_LINK_IP6TNL,
        KIND_LINK_VTI, KIND_LINK_VTI6, KIND_LINK_XFRM
    };
    for (size_t i = 0; i < ARRAY_SIZE(kinds); i++) {
        const char *name = node_kind_lookup(kinds[i])->name;
        if (matches(type, name, strlen(name) + 1)) {
            obs->kind = kinds[i];
            break;
        }
    }
    if (!obs->kind || !data) {
        if (!data && obs->kind == KIND_LINK_XFRM)
            obs->kind = 0;
        return 0;
    }
    if (obs->kind == KIND_LINK_VTI || obs->kind == KIND_LINK_VTI6 ||
        obs->kind == KIND_LINK_XFRM)
        return parse_ipsec(data, obs);

    bool ipv6 = obs->kind == KIND_LINK_IP6GRE ||
                obs->kind == KIND_LINK_IP6GRETAP || obs->kind == KIND_LINK_IP6TNL;
    bool gre = obs->kind == KIND_LINK_GRE || obs->kind == KIND_LINK_GRETAP ||
               obs->kind == KIND_LINK_IP6GRE || obs->kind == KIND_LINK_IP6GRETAP;
    struct tunnel_attrs *a = &obs->attrs;
    struct tunnel6_attrs *ip6 = &obs->ip6;
    const struct {
        unsigned int type;
        size_t size;
        void *value;
    } fields[] = {
#define ATTR(g, i, v) { gre ? IFLA_GRE_##g : IFLA_IPTUN_##i, sizeof(v), &(v) }
        [TUN_DEV] = ATTR(LINK, LINK, obs->dev_ifindex),
        [TUN_LOCAL] = {gre ? IFLA_GRE_LOCAL : IFLA_IPTUN_LOCAL,
                       ipv6 ? sizeof(ip6->local) : sizeof(a->local),
                       ipv6 ? (void *)ip6->local : (void *)&a->local},
        [TUN_REMOTE] = {gre ? IFLA_GRE_REMOTE : IFLA_IPTUN_REMOTE,
                        ipv6 ? sizeof(ip6->remote) : sizeof(a->remote),
                        ipv6 ? (void *)ip6->remote : (void *)&a->remote},
        [TUN_TTL] = {gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, sizeof(uint8_t),
                     ipv6 ? &ip6->hoplimit : &a->ttl},
        [TUN_TOS] = ATTR(TOS, TOS, a->tos),
        [TUN_PMTUDISC] = ATTR(PMTUDISC, PMTUDISC, a->pmtudisc),
        [TUN_ENCAPLIMIT] = ATTR(ENCAP_LIMIT, ENCAP_LIMIT, ip6->encaplimit),
        [TUN_FLOWINFO] = ATTR(FLOWINFO, FLOWINFO, ip6->flowinfo),
        [TUN_FLAGS] = ATTR(FLAGS, FLAGS, ip6->flags),
#undef ATTR
        [TUN_IFLAGS] = {IFLA_GRE_IFLAGS, sizeof(a->iflags), &a->iflags},
        [TUN_OFLAGS] = {IFLA_GRE_OFLAGS, sizeof(a->oflags), &a->oflags},
        [TUN_IKEY] = {IFLA_GRE_IKEY, sizeof(a->ikey), &a->ikey},
        [TUN_OKEY] = {IFLA_GRE_OKEY, sizeof(a->okey), &a->okey},
        [TUN_PROTO] = {IFLA_IPTUN_PROTO, sizeof(obs->proto), &obs->proto},
    };
    int len = RTA_PAYLOAD(data);
    for (const struct rtattr *r = RTA_DATA(data); RTA_OK(r, len); r = RTA_NEXT(r, len)) {
        for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
            if ((gre && i == TUN_PROTO) ||
                (!gre && i >= TUN_IFLAGS && i <= TUN_OKEY) ||
                (ipv6 && (i == TUN_TOS || i == TUN_PMTUDISC)) ||
                (!ipv6 && i >= TUN_ENCAPLIMIT))
                continue;
            if ((r->rta_type & NLA_TYPE_MASK) != fields[i].type)
                continue;
            if (RTA_PAYLOAD(r) != fields[i].size)
                return -EPROTO;
            memcpy(fields[i].value, RTA_DATA(r), fields[i].size);
            obs->mask |= 1u << i;
            break;
        }
    }
    if (len)
        return -EPROTO;
    a->iflags = ntohs(a->iflags);
    a->oflags = ntohs(a->oflags);
    a->ikey = ntohl(a->ikey);
    a->okey = ntohl(a->okey);
    ip6->flowinfo = ntohl(ip6->flowinfo);
    ip6->flags &= ~TUN6_CAP_MASK;
    return 0;
}

static int create_link(const char *name, const char *type,
                       const struct field *fields, size_t count)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[256];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    put(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put(&req.nh, IFLA_INFO_KIND, type, strlen(type) + 1);
    struct rtattr *data = put(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    for (size_t i = 0; i < count; i++) {
        const struct field *f = &fields[i];
        if (!f->type)
            continue;
        put(&req.nh, f->type, f->value, f->size);
    }
    end(&req.nh, data);
    end(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}


static int create_or_adopt(const char *name, const char *type, bool gre,
                           bool ipv6, uint32_t link,
                           const struct field *fields, size_t count)
{
    int index = kernel_link_get_ifindex(name);
    if (index > 0) {
        union { struct nlmsghdr align; char buf[8192]; } reply;
        int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
        if (ret)
            return ret;
        struct nlmsghdr *nh = (void *)reply.buf;
        struct ifinfomsg *ifi = NLMSG_DATA(nh);
        const struct rtattr *info = find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
        const struct rtattr *data = nested(info, IFLA_INFO_DATA);
        if (!matches(nested(info, IFLA_INFO_KIND), type, strlen(type) + 1) || !data ||
            find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINK_NETNSID))
            return -EINVAL;
        /* Do not adopt a tunnel using an unsupported encapsulation/mode. */
        if (nested(data, gre ? IFLA_GRE_COLLECT_METADATA : IFLA_IPTUN_COLLECT_METADATA) ||
            !zero_or_missing(nested(data, gre ? IFLA_GRE_ENCAP_TYPE : IFLA_IPTUN_ENCAP_TYPE)) ||
            !zero_or_missing(nested(data, gre ? IFLA_GRE_FWMARK : IFLA_IPTUN_FWMARK)) ||
            (!ipv6 && gre && !zero_or_missing(nested(data, IFLA_GRE_IGNORE_DF))) ||
            (!ipv6 && !gre && !zero_or_missing(nested(data, IFLA_IPTUN_FLAGS))))
            return -EOPNOTSUPP;
        for (size_t i = 0; i < count; i++) {
            const struct field *f = &fields[i];
            if (!f->type)
                continue;
            const struct rtattr *a = nested(data, f->type);
            /* All scalar values are supplied by the normal kernel dump.
             * An omitted optional link means no binding. */
            if (i == 0 && !a && !link)
                continue;
            if (ipv6 && f->type == (gre ? IFLA_GRE_FLAGS : IFLA_IPTUN_FLAGS)) {
                /* Kernel-derived CAP_XMIT, CAP_RCV and CAP_PER_PACKET
                 * bits are not configuration. Compare all other flags. */
                uint32_t observed, expected;
                if (!a || RTA_PAYLOAD(a) != sizeof(observed))
                    return -EINVAL;
                memcpy(&observed, RTA_DATA(a), sizeof(observed));
                memcpy(&expected, f->value, sizeof(expected));
                if ((observed & ~TUN6_CAP_MASK) != expected)
                    return -EINVAL;
            } else if (!matches(a, f->value, f->size)) {
                return -EINVAL;
            }
        }
        return 0;
    }
    if (index != -ENODEV && index != -ENXIO)
        return index;

    return create_link(name, type, fields, count);
}
int kernel_tunnel_create(const char *name, node_kind_t kind, const char *dev,
                         const struct tunnel_attrs *attrs)
{
    if (!attrs || !kernel_virtual_name_valid(name))
        return -EINVAL;
    bool gre = kind == KIND_LINK_GRE || kind == KIND_LINK_GRETAP;
    if (!gre && kind != KIND_LINK_IPIP && kind != KIND_LINK_SIT)
        return -EINVAL;
    const char *type = node_kind_lookup(kind)->name;
    int lower = dev ? kernel_link_get_ifindex(dev) : 0;
    if (lower < 0)
        return lower;
    if (dev && !lower)
        return -ENODEV;
    uint32_t link = lower;
    uint32_t ikey = htonl(attrs->ikey), okey = htonl(attrs->okey);
    uint16_t iflags = htons(attrs->iflags), oflags = htons(attrs->oflags);
    uint8_t proto = kind == KIND_LINK_SIT ? IPPROTO_IPV6 : IPPROTO_IPIP;

#define ATTR(g, i, v) { gre ? IFLA_GRE_##g : IFLA_IPTUN_##i, sizeof(v), &(v) }
    const struct field fields[] = {
        ATTR(LINK, LINK, link),
        ATTR(LOCAL, LOCAL, attrs->local),
        ATTR(REMOTE, REMOTE, attrs->remote),
        ATTR(TTL, TTL, attrs->ttl),
        ATTR(TOS, TOS, attrs->tos),
        ATTR(PMTUDISC, PMTUDISC, attrs->pmtudisc),
        {gre ? IFLA_GRE_IFLAGS : 0, sizeof(iflags), &iflags},
        {gre ? IFLA_GRE_OFLAGS : 0, sizeof(oflags), &oflags},
        {gre ? IFLA_GRE_IKEY : 0, sizeof(ikey), &ikey},
        {gre ? IFLA_GRE_OKEY : 0, sizeof(okey), &okey},
        {gre ? 0 : IFLA_IPTUN_PROTO, sizeof(proto), &proto},
    };
#undef ATTR
    return create_or_adopt(name, type, gre, false, link, fields, ARRAY_SIZE(fields));
}

int kernel_tunnel6_create(const char *name, node_kind_t kind, const char *dev,
                          const struct tunnel_attrs *attrs,
                          const struct tunnel6_attrs *ip6)
{
    if (!attrs || !ip6 || !kernel_virtual_name_valid(name))
        return -EINVAL;
    bool gre = kind == KIND_LINK_IP6GRE || kind == KIND_LINK_IP6GRETAP;
    if (!gre && kind != KIND_LINK_IP6TNL)
        return -EINVAL;
    int lower = dev ? kernel_link_get_ifindex(dev) : 0;
    if (lower < 0)
        return lower;
    if (dev && !lower)
        return -ENODEV;
    uint32_t link = lower;
    uint32_t flowinfo = htonl(ip6->flowinfo);
    uint32_t ikey = htonl(attrs->ikey), okey = htonl(attrs->okey);
    uint16_t iflags = htons(attrs->iflags), oflags = htons(attrs->oflags);

#define ATTR(g, i, v) { gre ? IFLA_GRE_##g : IFLA_IPTUN_##i, sizeof(v), &(v) }
    const struct field fields[] = {
        ATTR(LINK, LINK, link),
        ATTR(LOCAL, LOCAL, ip6->local),
        ATTR(REMOTE, REMOTE, ip6->remote),
        ATTR(TTL, TTL, ip6->hoplimit),
        ATTR(ENCAP_LIMIT, ENCAP_LIMIT, ip6->encaplimit),
        ATTR(FLOWINFO, FLOWINFO, flowinfo),
        ATTR(FLAGS, FLAGS, ip6->flags),
        {gre ? IFLA_GRE_IFLAGS : 0, sizeof(iflags), &iflags},
        {gre ? IFLA_GRE_OFLAGS : 0, sizeof(oflags), &oflags},
        {gre ? IFLA_GRE_IKEY : 0, sizeof(ikey), &ikey},
        {gre ? IFLA_GRE_OKEY : 0, sizeof(okey), &okey},
        {gre ? 0 : IFLA_IPTUN_PROTO, sizeof(ip6->proto), &ip6->proto},
    };
#undef ATTR
    return create_or_adopt(name, node_kind_lookup(kind)->name, gre, true, link,
                           fields, ARRAY_SIZE(fields));
}

/* Shared fixed-endpoint UDP overlay encoder. Omitted tunables use the
 * kernel defaults; identity and explicitly configured fields are compared
 * on adoption. Do not silently adopt a different endpoint or device mode. */
int kernel_overlay_create(const char *name, node_kind_t kind, const char *dev,
                          const struct overlay_attrs *a)
{
    bool vx = kind == KIND_LINK_VXLAN;
    if (!a || (!vx && kind != KIND_LINK_GENEVE) ||
        !kernel_virtual_name_valid(name) ||
        (a->family != AF_INET && a->family != AF_INET6) || (!vx && dev))
        return -EINVAL;
    int lower = dev ? kernel_link_get_ifindex(dev) : 0;
    if (lower < 0)
        return lower;
    if (dev && !lower)
        return -ENODEV;
    uint32_t link = lower;
    bool ipv6 = a->family == AF_INET6;
    size_t addrlen = ipv6 ? 16 : 4;
    uint16_t port = htons(a->value[OV_PORT]);
    uint32_t label = htonl(a->value[OV_LABEL]);
    uint8_t ttl = a->value[OV_TTL] == OV_TTL_INHERIT ? 0 : a->value[OV_TTL];
    uint8_t inherit = a->value[OV_TTL] == OV_TTL_INHERIT;
    uint8_t tos = a->value[OV_TOS], df = a->value[OV_DF];
    uint8_t csum = a->value[OV_CSUM], zero_tx = a->value[OV_ZERO_TX];
    uint8_t zero_rx = a->value[OV_ZERO_RX], learning = a->value[OV_LEARNING];
    struct ifla_vxlan_port_range ports = {
        .low = htons(a->srcport[0]), .high = htons(a->srcport[1]),
    };
#define ATTR(f, v, g, x) { (a->fields & OV_FIELD(f)) ? \
                          (vx ? IFLA_VXLAN_##v : IFLA_GENEVE_##g) : 0, sizeof(x), &(x) }
#define VX(f, v, x) { vx && (a->fields & OV_FIELD(f)) ? IFLA_VXLAN_##v : 0, sizeof(x), &(x) }
    const struct field fields[] = {
        {vx ? IFLA_VXLAN_ID : IFLA_GENEVE_ID, 4, &a->value[OV_ID]},
        {vx ? (ipv6 ? IFLA_VXLAN_GROUP6 : IFLA_VXLAN_GROUP) :
              (ipv6 ? IFLA_GENEVE_REMOTE6 : IFLA_GENEVE_REMOTE), addrlen, a->remote},
        {vx ? IFLA_VXLAN_PORT : IFLA_GENEVE_PORT, sizeof(port), &port},
        {vx && link ? IFLA_VXLAN_LINK : 0, sizeof(link), &link},
        {vx ? (ipv6 ? IFLA_VXLAN_LOCAL6 : IFLA_VXLAN_LOCAL) : 0, addrlen, a->local},
        /* GENEVE gives TTL_INHERIT precedence over TTL, even when false. */
        {(a->fields & OV_FIELD(OV_TTL)) && (vx || !inherit) ?
            (vx ? IFLA_VXLAN_TTL : IFLA_GENEVE_TTL) : 0, sizeof(ttl), &ttl},
        /* VXLAN accepts an NLA_FLAG on creation, but dumps an NLA_U8. */
        {(a->fields & OV_FIELD(OV_TTL)) && inherit ?
            (vx ? IFLA_VXLAN_TTL_INHERIT : IFLA_GENEVE_TTL_INHERIT) : 0,
            vx ? 0 : sizeof(inherit), &inherit},
        ATTR(OV_TOS, TOS, TOS, tos),
        ATTR(OV_DF, DF, DF, df),
        ATTR(OV_LABEL, LABEL, LABEL, label),
        ATTR(OV_CSUM, UDP_CSUM, UDP_CSUM, csum),
        ATTR(OV_ZERO_TX, UDP_ZERO_CSUM6_TX, UDP_ZERO_CSUM6_TX, zero_tx),
        ATTR(OV_ZERO_RX, UDP_ZERO_CSUM6_RX, UDP_ZERO_CSUM6_RX, zero_rx),
        VX(OV_LEARNING, LEARNING, learning),
        VX(OV_AGEING, AGEING, a->value[OV_AGEING]),
        VX(OV_LIMIT, LIMIT, a->value[OV_LIMIT]),
        VX(OV_SRCPORT, PORT_RANGE, ports),
    };
#undef ATTR
#undef VX
    const char *type = node_kind_lookup(kind)->name;
    int index = kernel_link_get_ifindex(name);
    if (index <= 0) {
        if (index != -ENODEV && index != -ENXIO)
            return index;
        return create_link(name, type, fields, ARRAY_SIZE(fields));
    }
    union { struct nlmsghdr align; char buf[8192]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    const struct rtattr *info = find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    if (!matches(nested(info, IFLA_INFO_KIND), type, strlen(type) + 1) || !data ||
        find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINK_NETNSID))
        return -EINVAL;
    if (vx) {
        static const uint16_t unsupported[] = {
            IFLA_VXLAN_COLLECT_METADATA, IFLA_VXLAN_GBP, IFLA_VXLAN_GPE,
            IFLA_VXLAN_PROXY, IFLA_VXLAN_RSC, IFLA_VXLAN_L2MISS, IFLA_VXLAN_L3MISS,
            IFLA_VXLAN_REMCSUM_TX, IFLA_VXLAN_REMCSUM_RX, IFLA_VXLAN_REMCSUM_NOPARTIAL,
            IFLA_VXLAN_VNIFILTER,
        };
        for (size_t i = 0; i < ARRAY_SIZE(unsupported); i++)
            if (!zero_or_missing(nested(data, unsupported[i])))
                return -EOPNOTSUPP;
        if ((!link && !zero_or_missing(nested(data, IFLA_VXLAN_LINK))) ||
            !zero_or_missing(nested(data, ipv6 ? IFLA_VXLAN_GROUP : IFLA_VXLAN_GROUP6)) ||
            !zero_or_missing(nested(data, ipv6 ? IFLA_VXLAN_LOCAL : IFLA_VXLAN_LOCAL6)))
            return -EINVAL;
    } else if (nested(data, IFLA_GENEVE_COLLECT_METADATA) ||
               nested(data, IFLA_GENEVE_INNER_PROTO_INHERIT)) {
        return -EOPNOTSUPP;
    }
    unsigned int inherit_type = vx ? IFLA_VXLAN_TTL_INHERIT : IFLA_GENEVE_TTL_INHERIT;
    if (a->fields & OV_FIELD(OV_TTL)) {
        const struct rtattr *r = nested(data, inherit_type);
        if (inherit ? !matches(r, &inherit, sizeof(inherit)) : !zero_or_missing(r))
            return -EINVAL;
    }
    for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
        const struct field *f = &fields[i];
        if (!f->type || f->type == inherit_type)
            continue;
        const struct rtattr *r = nested(data, f->type);
        /* Older dumps can omit an unspecified VXLAN local address. */
        if (i == 4 && !r && !memcmp(a->local, (uint8_t[16]){0}, 16))
            continue;
        if (!matches(r, f->value, f->size))
            return -EINVAL;
    }
    return 0;
}

/* GETLINK emits TTL_INHERIT as u8 for both kinds, including VXLAN
 * (where NEWLINK instead accepts a flag). Do not infer fixed TTL from
 * a partial dump without the inheritance attribute. */
int kernel_overlay_parse_linkinfo(const struct rtattr *info,
                                  struct overlay_observation *obs)
{
    memset(obs, 0, sizeof(*obs));
    const struct rtattr *type = nested(info, IFLA_INFO_KIND);
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    bool vx = matches(type, "vxlan", sizeof("vxlan"));
    if (!vx && !matches(type, "geneve", sizeof("geneve")))
        return 0;
    obs->kind = vx ? KIND_LINK_VXLAN : KIND_LINK_GENEVE;
    if (!data)
        return 0;
    struct overlay_attrs *a = &obs->attrs;
    uint8_t inherit = 0;
    bool inherit_known = false;
    const struct {
        uint16_t type;
        uint8_t field, size;
    } fields[] = {
#define ATTR(f, v, g, n) { vx ? IFLA_VXLAN_##v : IFLA_GENEVE_##g, OV_##f, n }
#define VX(f, v, n) { vx ? IFLA_VXLAN_##v : 0, OV_##f, n }
        ATTR(ID, ID, ID, 4),
        ATTR(PORT, PORT, PORT, 2),
        ATTR(TTL, TTL, TTL, 1),
        ATTR(TOS, TOS, TOS, 1),
        ATTR(DF, DF, DF, 1),
        ATTR(LABEL, LABEL, LABEL, 4),
        ATTR(CSUM, UDP_CSUM, UDP_CSUM, 1),
        ATTR(ZERO_TX, UDP_ZERO_CSUM6_TX, UDP_ZERO_CSUM6_TX, 1),
        ATTR(ZERO_RX, UDP_ZERO_CSUM6_RX, UDP_ZERO_CSUM6_RX, 1),
        VX(DEV, LINK, 4),
        VX(LEARNING, LEARNING, 1),
        VX(AGEING, AGEING, 4),
        VX(LIMIT, LIMIT, 4),
        VX(SRCPORT, PORT_RANGE, 4),
#undef ATTR
#undef VX
    };
    int len = RTA_PAYLOAD(data);
    for (const struct rtattr *r = RTA_DATA(data); RTA_OK(r, len); r = RTA_NEXT(r, len)) {
        unsigned int k = r->rta_type & NLA_TYPE_MASK;
        if (k == (vx ? IFLA_VXLAN_TTL_INHERIT : IFLA_GENEVE_TTL_INHERIT)) {
            if (RTA_PAYLOAD(r) != 1)
                return -EPROTO;
            memcpy(&inherit, RTA_DATA(r), 1);
            inherit_known = true;
            continue;
        }
        if (k == (vx ? IFLA_VXLAN_COLLECT_METADATA : IFLA_GENEVE_COLLECT_METADATA)) {
            if (RTA_PAYLOAD(r) != (vx ? 1u : 0u))
                return -EPROTO;
            obs->external = !vx || !zero_or_missing(r);
            continue;
        }
        bool local = vx && (k == IFLA_VXLAN_LOCAL || k == IFLA_VXLAN_LOCAL6);
        bool remote = k == (vx ? IFLA_VXLAN_GROUP : IFLA_GENEVE_REMOTE) ||
                      k == (vx ? IFLA_VXLAN_GROUP6 : IFLA_GENEVE_REMOTE6);
        if (local || remote) {
            bool ip6 = k == (vx ? IFLA_VXLAN_GROUP6 : IFLA_GENEVE_REMOTE6) ||
                       (local && k == IFLA_VXLAN_LOCAL6);
            int family = ip6 ? AF_INET6 : AF_INET;
            size_t size = ip6 ? 16 : 4;
            if (RTA_PAYLOAD(r) != size || (a->family && a->family != family))
                return -EPROTO;
            a->family = family;
            memcpy(local ? a->local : a->remote, RTA_DATA(r), size);
            a->fields |= OV_FIELD(local ? OV_LOCAL : OV_REMOTE);
            continue;
        }
        for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
            if (!fields[i].type || fields[i].type != k)
                continue;
            unsigned int f = fields[i].field;
            if (RTA_PAYLOAD(r) != fields[i].size)
                return -EPROTO;
            if (f == OV_SRCPORT) {
                memcpy(a->srcport, RTA_DATA(r), sizeof(a->srcport));
                a->srcport[0] = ntohs(a->srcport[0]);
                a->srcport[1] = ntohs(a->srcport[1]);
            } else if (fields[i].size == 1) {
                a->value[f] = *(const uint8_t *)RTA_DATA(r);
            } else if (fields[i].size == 2) {
                uint16_t v;
                memcpy(&v, RTA_DATA(r), sizeof(v));
                a->value[f] = ntohs(v);
            } else {
                memcpy(&a->value[f], RTA_DATA(r), sizeof(uint32_t));
                if (f == OV_LABEL)
                    a->value[f] = ntohl(a->value[f]);
            }
            a->fields |= OV_FIELD(f);
            break;
        }
    }
    if (len)
        return -EPROTO;
    if (inherit_known && inherit) {
        a->value[OV_TTL] = OV_TTL_INHERIT;
        a->fields |= OV_FIELD(OV_TTL);
    } else if (!inherit_known) {
        a->value[OV_TTL] = 0;
        a->fields &= ~OV_FIELD(OV_TTL);
    }
    if (vx && (a->fields & OV_FIELD(OV_REMOTE)) &&
        (a->family == AF_INET ? (a->remote[0] & 0xf0) == 0xe0 : a->remote[0] == 0xff)) {
        a->fields &= ~OV_FIELD(OV_REMOTE);
        a->fields |= OV_FIELD(OV_GROUP);
    }
    return 0;
}

/* VTI and XFRM use their own UAPI attribute namespaces, not GRE flags.
 * Adopt only matching devices; never change a live tunnel implicitly. */
static int ipsec_create_or_adopt(const char *name, const char *type,
                                 const struct field *fields, size_t count,
                                 bool xfrm, bool external)
{
    int index = kernel_link_get_ifindex(name);
    if (index == -ENODEV || index == -ENXIO)
        return create_link(name, type, fields, count);
    if (index <= 0)
        return index ? index : -ENODEV;

    union { struct nlmsghdr align; char buf[8192]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    const struct rtattr *info = find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    if (!matches(nested(info, IFLA_INFO_KIND), type, strlen(type) + 1) || !data ||
        find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINK_NETNSID))
        return -EINVAL;
    if (xfrm && !!nested(data, IFLA_XFRM_COLLECT_METADATA) != external)
        return -EINVAL;
    for (size_t i = 0; i < count; i++) {
        const struct field *f = &fields[i];
        if (!f->type)
            continue;
        const struct rtattr *a = nested(data, f->type);
        /* Some kernels omit zero-valued optional attributes. */
        if (!a && f->size) {
            const uint8_t *p = f->value;
            bool zero = true;
            for (size_t j = 0; j < f->size; j++)
                zero &= !p[j];
            if (zero)
                continue;
        }
        if (!matches(a, f->value, f->size))
            return -EINVAL;
    }
    return 0;
}

int kernel_vti_create(const char *name, node_kind_t kind, const char *dev,
                      const struct tunnel_attrs *attrs,
                      const struct tunnel6_attrs *ip6)
{
    bool ipv6 = kind == KIND_LINK_VTI6;
    if (!attrs || (ipv6 && !ip6) || (!ipv6 && kind != KIND_LINK_VTI) ||
        !kernel_virtual_name_valid(name))
        return -EINVAL;
    int lower = dev ? kernel_link_get_ifindex(dev) : 0;
    if (lower < 0 || (dev && !lower))
        return lower < 0 ? lower : -ENODEV;
    uint32_t link = lower;
    uint32_t ikey = htonl(attrs->ikey), okey = htonl(attrs->okey);
    const struct field fields[] = {
        {IFLA_VTI_LINK, sizeof(link), &link},
        {IFLA_VTI_LOCAL, ipv6 ? 16 : 4,
         ipv6 ? (const void *)ip6->local : (const void *)&attrs->local},
        {IFLA_VTI_REMOTE, ipv6 ? 16 : 4,
         ipv6 ? (const void *)ip6->remote : (const void *)&attrs->remote},
        {IFLA_VTI_IKEY, sizeof(ikey), &ikey},
        {IFLA_VTI_OKEY, sizeof(okey), &okey},
        {IFLA_VTI_FWMARK, sizeof(attrs->fwmark), &attrs->fwmark},
    };
    return ipsec_create_or_adopt(name, ipv6 ? "vti6" : "vti", fields,
                                 ARRAY_SIZE(fields), false, false);
}

int kernel_xfrm_create(const char *name, const char *dev, uint32_t if_id,
                       bool external)
{
    if (!kernel_virtual_name_valid(name) ||
        (external ? (dev || if_id) : !if_id))
        return -EINVAL;
    int lower = dev ? kernel_link_get_ifindex(dev) : 0;
    if (lower < 0 || (dev && !lower))
        return lower < 0 ? lower : -ENODEV;
    uint32_t link = lower;
    const struct field fields[] = {
        {IFLA_XFRM_LINK, sizeof(link), &link},
        {IFLA_XFRM_IF_ID, sizeof(if_id), &if_id},
        {external ? IFLA_XFRM_COLLECT_METADATA : 0, 0, NULL},
    };
    return ipsec_create_or_adopt(name, "xfrm", fields, ARRAY_SIZE(fields),
                                 true, external);
}
