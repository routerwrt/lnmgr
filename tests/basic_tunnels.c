/* Native tunnel creation, adoption, validation, dependency and VLAN ordering. */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <linux/if_tunnel.h>
#include <linux/ip6_tunnel.h>

#include "config.h"
#include "graph.h"
#include "features/features_tunnel.h"
#include "features/features_overlay.h"
#include "kernel/kernel_tunnel.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_bridge.h"
#include "kernel/kernel_address.h"
#include "kernel/kernel_route.h"

struct link {
    const char *name, *kind;
    unsigned int index, master, vlans;
    bool up, addressed;
    union { struct nlmsghdr nh; char buf[512]; } msg;
};
static struct link links[] = {
    {.name="lmgre0", .kind="gre"}, {.name="lmgretap0", .kind="gretap"},
    {.name="lmipip0", .kind="ipip"}, {.name="lmsit0", .kind="sit"},
    {.name="lmtunwan", .kind="veth"}, {.name="lmtunpeer", .kind="veth"},
    {.name="lmtunbr", .kind="bridge"},
    {.name="lm6gre0", .kind="ip6gre"}, {.name="lm6tap0", .kind="ip6gretap"},
    {.name="lm6tnl0", .kind="ip6tnl"}, {.name="lm6tnl4", .kind="ip6tnl"},
    {.name="lm6tnl6", .kind="ip6tnl"},
    {.name="lm6wan", .kind="veth"}, {.name="lm6peer", .kind="veth"},
    {.name="lm6br", .kind="bridge"},
    {.name="lmovwan", .kind="veth"}, {.name="lmovpeer", .kind="veth"},
    {.name="lmovbr", .kind="bridge"},
    {.name="lmvx4", .kind="vxlan"}, {.name="lmvx6", .kind="vxlan"},
    {.name="lmgeneve4", .kind="geneve"}, {.name="lmgeneve6", .kind="geneve"},
    {.name="lmvxmc4", .kind="vxlan"}, {.name="lmvxmc6", .kind="vxlan"},
    {.name="lmsecwan", .kind="veth"}, {.name="lmsecpeer", .kind="veth"},
    {.name="lmsecvrf", .kind="vrf"}, {.name="lmvti0", .kind="vti"},
    {.name="lmvti6", .kind="vti6"}, {.name="lmxfrm0", .kind="xfrm"},
    {.name="lmxfrm1", .kind="xfrm"}, {.name="lmxfrmext", .kind="xfrm"},
};
static unsigned int creates, attaches, addresses, routes;
static int create_error;
static bool wrong_kind, missing_data, unsupported_flags;
unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_veth_create(const char *name, const char *peer);
int __wrap_kernel_bridge_create(const char *name, bool filtering);
int __wrap_kernel_bridge_add_port(const char *name, const char *port);
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid,
                                  bool untagged, bool pvid, bool self);
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr);
int __wrap_kernel_vrf_create(const char *name, uint32_t table);
int __wrap_kernel_vrf_add_port(const char *vrf, uint32_t table, const char *port);
int __wrap_kernel_route_add(const char *name, const struct ip_route *route);

static struct link *byname(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (!strcmp(links[i].name, name))
            return &links[i];
    assert(!"unexpected name");
    return NULL;
}
static void create(struct link *l)
{
    l->index = 1u + (unsigned int)(l - links);
}
unsigned int __wrap_if_nametoindex(const char *name)
{
    struct link *l = byname(name);
    if (!l->index)
        errno = ENODEV;
    return l->index;
}
static struct rtattr *find(struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}
static struct rtattr *nested(struct rtattr *a, unsigned int type)
{
    assert(a);
    return find(RTA_DATA(a), RTA_PAYLOAD(a), type);
}
static uint32_t val(struct rtattr *a, unsigned int type, size_t len)
{
    struct rtattr *v = nested(a, type);
    assert(v && RTA_PAYLOAD(v) == len);
    /* Copy into correct-width scalars also on big endian. */
    if (len == 1) {
        uint8_t x; memcpy(&x, RTA_DATA(v), len); return x;
    }
    if (len == 2) {
        uint16_t x; memcpy(&x, RTA_DATA(v), len); return x;
    }
    uint32_t x; assert(len == 4); memcpy(&x, RTA_DATA(v), len); return x;
}

static void verify_ipv6(struct link *l, struct rtattr *data)
{
    bool gre = strcmp(l->kind, "ip6tnl") != 0;
    bool tap = !strcmp(l->kind, "ip6gretap");
    bool v4 = l == byname("lm6tnl4"), v6 = l == byname("lm6tnl6");
    struct link *wan = byname("lm6wan");
    assert(wan->up && wan->addressed);
    assert(val(data, gre ? IFLA_GRE_LINK : IFLA_IPTUN_LINK, 4) == wan->index);
    const char *remote = gre ? "fd00:60::20" :
                         v4 ? "fd00:60::40" : v6 ? "fd00:60::60" : "fd00:60::30";
    struct in6_addr a;
    assert(inet_pton(AF_INET6, "fd00:60::10", &a) == 1);
    struct rtattr *r = nested(data, gre ? IFLA_GRE_LOCAL : IFLA_IPTUN_LOCAL);
    assert(r && RTA_PAYLOAD(r) == 16 && !memcmp(RTA_DATA(r), &a, 16));
    assert(inet_pton(AF_INET6, remote, &a) == 1);
    r = nested(data, gre ? IFLA_GRE_REMOTE : IFLA_IPTUN_REMOTE);
    assert(r && RTA_PAYLOAD(r) == 16 && !memcmp(RTA_DATA(r), &a, 16));
    assert(val(data, gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, 1) == (tap ? 0u : v4 ? 32u : 64u));
    assert(val(data, gre ? IFLA_GRE_ENCAP_LIMIT : IFLA_IPTUN_ENCAP_LIMIT, 1) == (v4 ? 0u : 4u));
    uint32_t flow = gre && !tap ? (46u << 20 | 74565u) : v6 ? 1048575u : 0;
    uint32_t flags = tap ? 7u : v6 ? IP6_TNL_F_USE_ORIG_TCLASS : 0;
    assert(ntohl(val(data, gre ? IFLA_GRE_FLOWINFO : IFLA_IPTUN_FLOWINFO, 4)) == flow);
    assert(val(data, gre ? IFLA_GRE_FLAGS : IFLA_IPTUN_FLAGS, 4) == flags);
    assert(!nested(data, gre ? IFLA_GRE_PMTUDISC : IFLA_IPTUN_PMTUDISC));
    if (gre) {
        assert(ntohs(val(data, IFLA_GRE_IFLAGS, 2)) == 0xa000);
        assert(ntohs(val(data, IFLA_GRE_OFLAGS, 2)) == (tap ? 0x3000 : 0xa000));
        assert(ntohl(val(data, IFLA_GRE_IKEY, 4)) == (tap ? 200u : 100u));
        assert(ntohl(val(data, IFLA_GRE_OKEY, 4)) == (tap ? 201u : 100u));
    } else {
        assert(val(data, IFLA_IPTUN_PROTO, 1) == (v4 ? IPPROTO_IPIP : v6 ? IPPROTO_IPV6 : 0));
    }
}

static bool overlay(struct link *l)
{
    return !strcmp(l->kind, "vxlan") || !strcmp(l->kind, "geneve");
}

static void verify_overlay(struct link *l, struct rtattr *data)
{
    bool vx = !strcmp(l->kind, "vxlan");
    bool mc = !strncmp(l->name, "lmvxmc", 6);
    bool ipv6 = l->name[strlen(l->name) - 1] == '6';
    unsigned int id = mc ? 3000 : vx ? 1000 : 2000;
    unsigned int port = vx ? (ipv6 && !mc ? 4790 : 4789) : ipv6 ? 6082 : 6081;
#define V(v, g, n) val(data, vx ? IFLA_VXLAN_##v : IFLA_GENEVE_##g, n)
    assert(V(ID, ID, 4) == id + ipv6);
    assert(ntohs(V(PORT, PORT, 2)) == port);
    unsigned int type = vx ? (ipv6 ? IFLA_VXLAN_GROUP6 : IFLA_VXLAN_GROUP) :
                             (ipv6 ? IFLA_GENEVE_REMOTE6 : IFLA_GENEVE_REMOTE);
    const char *remote = mc ? (ipv6 ? "ff05::100" : "239.1.1.100") :
                              (ipv6 ? "fd00:80::20" : "192.0.2.20");
    uint8_t addr[16];
    int family = ipv6 ? AF_INET6 : AF_INET;
    size_t len = ipv6 ? 16 : 4;
    assert(inet_pton(family, remote, addr) == 1);
    struct rtattr *r = nested(data, type);
    assert(r && RTA_PAYLOAD(r) == len && !memcmp(RTA_DATA(r), addr, len));
    if (vx) {
        struct link *wan = byname("lmovwan");
        assert(wan->up && wan->addressed);
        assert(val(data, IFLA_VXLAN_LINK, 4) == wan->index);
        assert(inet_pton(family, ipv6 ? "fd00:80::10" : "192.0.2.10", addr) == 1);
        r = nested(data, ipv6 ? IFLA_VXLAN_LOCAL6 : IFLA_VXLAN_LOCAL);
        assert(r && RTA_PAYLOAD(r) == len && !memcmp(RTA_DATA(r), addr, len));
    }
    if (vx) {
        assert(V(TTL, TTL, 1) == (mc ? 16u : ipv6 ? 0u : 64u));
        r = nested(data, IFLA_VXLAN_TTL_INHERIT);
        if (!mc && ipv6)
            assert(r && RTA_PAYLOAD(r) == 0);
        else
            assert(!r);
    } else if (ipv6) {
        assert(V(TTL, TTL, 1) == 32);
        assert(!nested(data, IFLA_GENEVE_TTL_INHERIT));
    } else {
        assert(!nested(data, IFLA_GENEVE_TTL));
        assert(V(TTL_INHERIT, TTL_INHERIT, 1) == 1);
    }
    if (mc)
        return;
    assert(V(TOS, TOS, 1) == (vx ? ipv6 ? 46u : 1u : ipv6 ? 1u : 16u));
    if (ipv6) {
        assert(ntohl(V(LABEL, LABEL, 4)) == (vx ? 74565u : 1048575u));
        assert(V(UDP_ZERO_CSUM6_TX, UDP_ZERO_CSUM6_TX, 1) == 0);
        assert(V(UDP_ZERO_CSUM6_RX, UDP_ZERO_CSUM6_RX, 1) == 0);
    } else {
        assert(V(DF, DF, 1) == (vx ? 2u : 1u));
        assert(V(UDP_CSUM, UDP_CSUM, 1) == 1);
    }
    if (vx) {
        assert(val(data, IFLA_VXLAN_LEARNING, 1) == !ipv6);
        assert(val(data, IFLA_VXLAN_AGEING, 4) == (ipv6 ? 120u : 300u));
        if (!ipv6) {
            assert(val(data, IFLA_VXLAN_LIMIT, 4) == 256);
            struct ifla_vxlan_port_range ports;
            r = nested(data, IFLA_VXLAN_PORT_RANGE);
            assert(r && RTA_PAYLOAD(r) == sizeof(ports));
            memcpy(&ports, RTA_DATA(r), sizeof(ports));
            assert(ntohs(ports.low) == 40000 && ntohs(ports.high) == 45000);
        }
    }
#undef V
}

static void verify_ipsec(struct link *l, struct rtattr *data)
{
    struct link *wan = byname("lmsecwan");
    if (!strcmp(l->kind, "xfrm")) {
        bool external = !strcmp(l->name, "lmxfrmext");
        bool bound = !strcmp(l->name, "lmxfrm0");
        assert(val(data, IFLA_XFRM_IF_ID, 4) == (external ? 0u : bound ? 300u : 301u));
        assert(val(data, IFLA_XFRM_LINK, 4) == (bound ? wan->index : 0));
        struct rtattr *flag = nested(data, IFLA_XFRM_COLLECT_METADATA);
        assert(external ? flag && !RTA_PAYLOAD(flag) : !flag);
        if (bound)
            assert(wan->up && wan->addressed);
        return;
    }
    bool ipv6 = !strcmp(l->kind, "vti6");
    assert(wan->up && wan->addressed);
    assert(val(data, IFLA_VTI_LINK, 4) == wan->index);
    assert(ntohl(val(data, IFLA_VTI_IKEY, 4)) == (ipv6 ? 200u : 100u));
    assert(ntohl(val(data, IFLA_VTI_OKEY, 4)) == (ipv6 ? 201u : 100u));
    assert(val(data, IFLA_VTI_FWMARK, 4) == (ipv6 ? 43u : 42u));
    if (ipv6) {
        struct in6_addr a;
        assert(inet_pton(AF_INET6, "fd00:90::10", &a) == 1);
        struct rtattr *r = nested(data, IFLA_VTI_LOCAL);
        assert(r && RTA_PAYLOAD(r) == 16 && !memcmp(RTA_DATA(r), &a, 16));
        assert(inet_pton(AF_INET6, "fd00:90::20", &a) == 1);
        r = nested(data, IFLA_VTI_REMOTE);
        assert(r && RTA_PAYLOAD(r) == 16 && !memcmp(RTA_DATA(r), &a, 16));
    } else {
        assert(val(data, IFLA_VTI_LOCAL, 4) == inet_addr("192.0.2.10"));
        assert(val(data, IFLA_VTI_REMOTE, 4) == inet_addr("192.0.2.20"));
    }
}

int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWLINK &&
           (nh->nlmsg_flags & (NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)) ==
           (NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);
    struct link *l = byname(RTA_DATA(find(a, len, IFLA_IFNAME)));
    assert(!l->index && !ifi->ifi_index);
    struct rtattr *info = find(a, len, IFLA_LINKINFO);
    assert(info && (info->rta_type & NLA_F_NESTED));
    assert(!strcmp(RTA_DATA(nested(info, IFLA_INFO_KIND)), l->kind));
    struct rtattr *data = nested(info, IFLA_INFO_DATA);
    assert(data && (data->rta_type & NLA_F_NESTED));
    if (!strcmp(l->kind, "xfrm") || !strncmp(l->kind, "vti", 3)) {
        verify_ipsec(l, data);
        goto verified;
    }
    if (overlay(l)) {
        verify_overlay(l, data);
        goto verified;
    }
    if (!strncmp(l->kind, "ip6", 3)) {
        verify_ipv6(l, data);
        goto verified;
    }
    bool gre = l == &links[0] || l == &links[1];
    struct link *wan = byname("lmtunwan");
    assert(wan->up && wan->addressed);
    assert(val(data, gre ? IFLA_GRE_LINK : IFLA_IPTUN_LINK, 4) == wan->index);
    assert(val(data, gre ? IFLA_GRE_LOCAL : IFLA_IPTUN_LOCAL, 4) == inet_addr("192.0.2.10"));
    assert(val(data, gre ? IFLA_GRE_REMOTE : IFLA_IPTUN_REMOTE, 4) == inet_addr("192.0.2.20"));
    unsigned int ttl = l == &links[0] || l == &links[3] ? 64 : 0;
    assert(val(data, gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, 1) == ttl);
    assert(val(data, gre ? IFLA_GRE_TOS : IFLA_IPTUN_TOS, 1) == (l == &links[0]));
    assert(val(data, gre ? IFLA_GRE_PMTUDISC : IFLA_IPTUN_PMTUDISC, 1) == (l != &links[2]));
    if (gre) {
        assert(ntohs(val(data, IFLA_GRE_IFLAGS, 2)) == (0x2000 | 0x8000));
        assert(ntohs(val(data, IFLA_GRE_OFLAGS, 2)) == (l == &links[0] ? 0xa000 : 0x3000));
        assert(ntohl(val(data, IFLA_GRE_IKEY, 4)) == (l == &links[0] ? 100u : 200u));
        assert(ntohl(val(data, IFLA_GRE_OKEY, 4)) == (l == &links[0] ? 100u : 201u));
    } else {
        assert(val(data, IFLA_IPTUN_PROTO, 1) == (l == &links[2] ? IPPROTO_IPIP : IPPROTO_IPV6));
    }
verified:
    creates++;
    if (create_error)
        return create_error;
    assert(nh->nlmsg_len <= sizeof(l->msg.buf));
    memcpy(l->msg.buf, nh, nh->nlmsg_len);
    create(l);
    return 0;
}

int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(index > 0 && (size_t)index <= ARRAY_SIZE(links));
    struct link *l = &links[index - 1];
    assert(l->index == (unsigned int)index && l->msg.nh.nlmsg_len <= size);
    memcpy(buf, l->msg.buf, l->msg.nh.nlmsg_len);
    struct nlmsghdr *nh = buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    struct rtattr *info = find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    if (wrong_kind)
        ((char *)RTA_DATA(nested(info, IFLA_INFO_KIND)))[0] = '!';
    if (!strncmp(l->kind, "ip6", 3)) {
        struct rtattr *flags = nested(nested(info, IFLA_INFO_DATA),
            !strcmp(l->kind, "ip6tnl") ? IFLA_IPTUN_FLAGS : IFLA_GRE_FLAGS);
        assert(flags && RTA_PAYLOAD(flags) == 4);
        uint32_t value;
        memcpy(&value, RTA_DATA(flags), 4);
        value |= 0x30000u; /* computed CAP_XMIT and CAP_RCV */
        if (unsupported_flags)
            value |= IP6_TNL_F_USE_ORIG_FWMARK;
        memcpy(RTA_DATA(flags), &value, 4);
    }
    if (!strcmp(l->kind, "vxlan")) {
        /* Creation uses a flag, GETLINK reports a u8 (including false). */
        struct rtattr *data = nested(info, IFLA_INFO_DATA);
        struct rtattr *flag = nested(data, IFLA_VXLAN_TTL_INHERIT);
        if (flag) {
            assert(RTA_PAYLOAD(flag) == 0);
            char *tail = (char *)flag + RTA_ALIGN(flag->rta_len);
            memmove(tail + RTA_ALIGN(1), tail,
                    (char *)nh + nh->nlmsg_len - tail);
            nh->nlmsg_len += RTA_ALIGN(1);
            data->rta_len += RTA_ALIGN(1);
            info->rta_len += RTA_ALIGN(1);
        } else {
            flag = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
            nh->nlmsg_len += RTA_ALIGN(RTA_LENGTH(1));
            data->rta_len += RTA_ALIGN(RTA_LENGTH(1));
            info->rta_len += RTA_ALIGN(RTA_LENGTH(1));
        }
        flag->rta_type = IFLA_VXLAN_TTL_INHERIT;
        flag->rta_len = RTA_LENGTH(1);
        *(uint8_t *)RTA_DATA(flag) = !strcmp(l->name, "lmvx6");
    }
    if (!strcmp(l->kind, "geneve")) {
        /* The kernel dump includes TTL and inheritance independently. */
        struct rtattr *data = nested(info, IFLA_INFO_DATA);
        struct rtattr *r = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
        bool inherited = nested(data, IFLA_GENEVE_TTL_INHERIT) != NULL;
        r->rta_type = inherited ? IFLA_GENEVE_TTL : IFLA_GENEVE_TTL_INHERIT;
        r->rta_len = RTA_LENGTH(1);
        *(uint8_t *)RTA_DATA(r) = 0;
        nh->nlmsg_len += RTA_ALIGN(r->rta_len);
        data->rta_len += RTA_ALIGN(r->rta_len);
        info->rta_len += RTA_ALIGN(r->rta_len);
    }
    if (overlay(l) && unsupported_flags) {
        struct rtattr *data = nested(info, IFLA_INFO_DATA);
        struct rtattr *r = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
        bool vx = !strcmp(l->kind, "vxlan");
        r->rta_type = vx ? IFLA_VXLAN_COLLECT_METADATA : IFLA_GENEVE_COLLECT_METADATA;
        r->rta_len = RTA_LENGTH(vx ? 1 : 0);
        if (vx)
            *(uint8_t *)RTA_DATA(r) = 1;
        nh->nlmsg_len += RTA_ALIGN(r->rta_len);
        data->rta_len += RTA_ALIGN(r->rta_len);
        info->rta_len += RTA_ALIGN(r->rta_len);
    }
    if (missing_data)
        nested(info, IFLA_INFO_DATA)->rta_type = IFLA_INFO_UNSPEC;
    return 0;
}

int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct link *l = byname(name);
    assert(up && l->index);
    if (l == &links[1] || l == byname("lm6tap0") ||
        (overlay(l) && strncmp(l->name, "lmvxmc", 6)))
        assert(l->master && l->vlans == 3);
    l->up = true;
    return 0;
}
int __wrap_kernel_veth_create(const char *name, const char *peer)
{
    create(byname(name)); create(byname(peer)); return 0;
}
int __wrap_kernel_bridge_create(const char *name, bool filtering)
{
    assert(filtering); create(byname(name)); return 0;
}
int __wrap_kernel_bridge_add_port(const char *name, const char *port)
{
    struct link *m = byname(name), *p = byname(port);
    assert(m->up && p->index);
    if (!p->master)
        attaches++;
    p->master = m->index;
    return 0;
}
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid,
                                  bool untagged, bool pvid, bool self)
{
    struct link *l = byname(name);
    assert(!untagged && !pvid && (vid == 100 || vid == 200));
    assert(self ? !strcmp(l->kind, "bridge") : l->master != 0);
    l->vlans |= vid == 100 ? 1 : 2;
    return 0;
}
int __wrap_kernel_vrf_create(const char *name, uint32_t table)
{
    assert(table == 9000);
    create(byname(name));
    return 0;
}
int __wrap_kernel_vrf_add_port(const char *vrf, uint32_t table, const char *port)
{
    assert(table == 9000);
    return __wrap_kernel_bridge_add_port(vrf, port);
}

int __wrap_kernel_address_add(const char *name, const struct ip_address *addr)
{
    struct link *l = byname(name);
    assert(l->up && addr);
    l->addressed = true;
    addresses++;
    return 0;
}
int __wrap_kernel_route_add(const char *name, const struct ip_route *route)
{
    assert(byname(name)->addressed && route);
    routes++;
    return 0;
}

static struct graph *load(const char *path)
{
    struct graph *g = graph_create();
    assert(g);
    if (config_load_file(g, path) || graph_prepare(g)) {
        graph_destroy(g); return NULL;
    }
    return g;
}
static bool valid(const char *nodes)
{
    char path[] = "/tmp/lnmgr-tunnels-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = load(path);
    unlink(path);
    bool ok = g != NULL;
    if (g) graph_destroy(g);
    return ok;
}

#define GRE "{\"id\":\"lmgre0\",\"type\":\"gre\",\"enabled\":true,\"auto\":true,"
#define REMOTE "\"remote\":\"192.0.2.20\""
#define TUN GRE "\"tunnel\":{" REMOTE
#define END "}}"
#define GRE6 "{\"id\":\"lm6gre0\",\"type\":\"ip6gre\",\"auto\":true,\"tunnel\":{"
#define REMOTE6 "\"remote\":\"fd00:60::20\""
#define TUN6 GRE6 REMOTE6
static void test_ipv6(void)
{
    assert(!valid(GRE6 "\"remote\":\"192.0.2.20\"}}"));
    assert(!valid(GRE6 "\"remote\":\"::\"}}"));
    assert(!valid(GRE6 "\"remote\":\"::1\"}}"));
    assert(!valid(GRE6 "\"remote\":\"ff02::1\"}}"));
    assert(!valid(GRE6 "\"remote\":\"fe80::1\"}}"));
    assert(!valid(GRE6 "\"remote\":\"::ffff:192.0.2.20\"}}"));
    assert(!valid(TUN6 ",\"local\":\"192.0.2.10\"}}"));
    assert(!valid(TUN6 ",\"local\":\"fd00:60::20\"}}"));
    assert(!valid(TUN6 ",\"hoplimit\":256}}"));
    assert(!valid(TUN6 ",\"tclass\":256}}"));
    assert(!valid(TUN6 ",\"flowlabel\":1048576}}"));
    assert(!valid(TUN6 ",\"encaplimit\":256}}"));
    assert(!valid(TUN6 ",\"mode\":\"any\"}}"));
    assert(!valid(TUN6 ",\"pmtudisc\":false}}"));
    assert(!valid(TUN6 ",\"ttl\":64}}"));
    assert(!valid(TUN ",\"hoplimit\":64" END));
    assert(!valid("{\"id\":\"bad\",\"type\":\"ip6tnl\",\"tunnel\":{" REMOTE6 ",\"key\":1}}"));
    assert(!valid("{\"id\":\"bad\",\"type\":\"ip6tnl\",\"tunnel\":{" REMOTE6 ",\"mode\":\"oops\"}}"));
    assert(!valid("{\"id\":\"lm6br\",\"type\":\"bridge\"},"
                  "{\"id\":\"lm6gre0\",\"type\":\"ip6gre\",\"master\":\"lm6br\",\"tunnel\":{" REMOTE6 "}}"));
    assert(valid(TUN6 ",\"local\":\"any\",\"key\":0,\"hoplimit\":0,\"tclass\":255,\"flowlabel\":1048575,\"encaplimit\":\"none\"}}"));
    assert(valid("{\"id\":\"lm6gre0\",\"tunnel\":{" REMOTE6 ",\"local\":\"::\"},\"type\":\"ip6gre\"}"));
    assert(valid("{\"id\":\"lm6tnl0\",\"type\":\"ip6tnl\",\"auto\":false}"));

    unsigned int count = creates, ports = attaches, addr_count = addresses, route_count = routes;
    struct graph *g = load("examples/basic_tunnels6.json");
    assert(g);
    struct node *n = graph_find_node(g, "lm6gre0");
    assert(n && n->topo.parent && !strcmp(n->topo.parent->id, "lm6wan"));
    assert(graph_del_node(g, "lm6wan") < 0);
    graph_evaluate(g);
    assert(creates == count + 5 && attaches == ports + 1 &&
           addresses == addr_count + 6 && routes == route_count + 1);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    assert(byname("lm6tap0")->vlans == 3);
    char path[] = "/tmp/lnmgr-tunnels6-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    graph_destroy(g);
    g = load(path);
    assert(g);
    unlink(path);
    graph_evaluate(g);
    assert(creates == count + 5 && attaches == ports + 1 &&
           addresses == addr_count + 12 && routes == route_count + 2);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);

    n = graph_find_node(g, "lm6gre0");
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    assert(f && f->ip6.flowinfo == (46u << 20 | 74565u));
    struct tunnel6_attrs different = f->ip6;
    different.hoplimit++;
    assert(kernel_tunnel6_create(n->id, n->kind, f->dev, &f->attrs, &different) == -EINVAL);
    unsupported_flags = true;
    assert(kernel_tunnel6_create(n->id, n->kind, f->dev, &f->attrs, &f->ip6) == -EINVAL);
    unsupported_flags = false;
    graph_destroy(g);
    puts("basic native IPv6 tunnels: OK");
}

#define VX "{\"id\":\"lmvx4\",\"type\":\"vxlan\",\"auto\":true,\"vxlan\":{"
#define GN "{\"id\":\"lmgeneve4\",\"type\":\"geneve\",\"auto\":true,\"geneve\":{"
#define OVREMOTE "\"id\":1000,\"remote\":\"192.0.2.20\""
static void test_overlays(void)
{
    assert(!valid(VX "\"id\":1000}}"));
    assert(!valid(VX "\"remote\":\"192.0.2.20\"}}"));
    assert(!valid(VX "\"id\":16777216,\"remote\":\"192.0.2.20\"}}"));
    assert(!valid(VX "\"id\":1,\"remote\":\"239.1.1.1\"}}"));
    assert(!valid(VX "\"id\":1,\"group\":\"239.1.1.1\"}}"));
    assert(!valid(VX OVREMOTE ",\"group\":\"239.1.1.1\"}}"));
    assert(!valid(VX OVREMOTE ",\"local\":\"fd00:80::1\"}}"));
    assert(!valid(VX OVREMOTE ",\"local\":\"192.0.2.20\"}}"));
    assert(!valid(VX OVREMOTE ",\"srcport\":[45000,40000]}}"));
    assert(!valid(VX OVREMOTE ",\"srcport\":[40000,45000,45001]}}"));
    assert(!valid(VX OVREMOTE ",\"srcport\":[0,65535]}}"));
    assert(!valid(VX OVREMOTE ",\"dstport\":0}}"));
    assert(!valid(VX OVREMOTE ",\"ttl\":256}}"));
    assert(!valid(VX OVREMOTE ",\"df\":\"invalid\"}}"));
    assert(!valid(VX OVREMOTE ",\"learning\":1}}"));
    assert(!valid(VX OVREMOTE ",\"dev\":\"lmvx4\"}}"));
    assert(!valid(VX OVREMOTE ",\"dev\":\"missing\"}}"));
    assert(!valid(VX OVREMOTE ",\"flowlabel\":1}}"));
    assert(!valid(GN OVREMOTE ",\"learning\":true}}"));
    assert(!valid(GN OVREMOTE ",\"local\":\"192.0.2.10\"}}"));
    assert(!valid(GN OVREMOTE ",\"dev\":\"lmovwan\"}}"));
    assert(!valid(GN "\"id\":1,\"remote\":\"fe80::20\"}}"));
    assert(!valid(GN "\"id\":1,\"remote\":\"fd00:80::20\",\"udpcsum\":true}}"));
    assert(!valid("{\"id\":\"lmvx4\",\"type\":\"vxlan\",\"enabled\":true,\"auto\":true}"));
    assert(!valid("{\"id\":\"lmvx4\",\"type\":\"geneve\",\"vxlan\":{" OVREMOTE "}}"));
    assert(valid(VX "\"id\":0,\"remote\":\"192.0.2.20\",\"ttl\":\"auto\",\"maxaddress\":4294967295}}"));
    assert(valid(VX OVREMOTE ",\"local\":\"any\",\"srcport\":[1,65535]}}"));
    assert(valid(GN "\"id\":16777215,\"remote\":\"fd00:80::20\",\"flowlabel\":1048575,\"udp6zerocsumtx\":true}}"));
    assert(valid("{\"id\":\"lmvx4\",\"type\":\"vxlan\",\"auto\":false}"));
    assert(valid("{\"id\":\"lmgeneve4\",\"type\":\"geneve\",\"auto\":false}"));
    assert(!valid(VX OVREMOTE ",\"dev\":\"lmovwan\"}},"
                  "{\"id\":\"lmovwan\",\"type\":\"ethernet\",\"requires\":[\"lmvx4\"]}"));

    unsigned int count = creates, ports = attaches, addr_count = addresses;
    struct graph *g = load("examples/basic_overlays.json");
    assert(g);
    struct node *n = graph_find_node(g, "lmvx4");
    assert(n && n->topo.parent && !strcmp(n->topo.parent->id, "lmovwan"));
    assert(graph_del_node(g, "lmovwan") < 0);
    graph_evaluate(g);
    assert(creates == count + 6 && attaches == ports + 4 && addresses == addr_count + 2);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    assert(byname("lmvx4")->vlans == 3 && byname("lmgeneve6")->vlans == 3);

    char path[] = "/tmp/lnmgr-overlay-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    graph_destroy(g);
    g = load(path);
    assert(g);
    unlink(path);
    graph_evaluate(g);
    assert(creates == count + 6 && attaches == ports + 4);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    n = graph_find_node(g, "lmvx4");
    const struct feat_overlay *f = feature_overlay_find(n);
    assert(f && f->attrs.value[OV_PORT] == 4789 && !(f->attrs.fields & OV_FIELD(OV_PORT)));
    struct overlay_attrs different = f->attrs;
    different.value[OV_ID]++;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &different) == -EINVAL);
    different = f->attrs;
    different.value[OV_TTL] = OV_TTL_INHERIT;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &different) == -EINVAL);
    n = graph_find_node(g, "lmvx6");
    f = feature_overlay_find(n);
    different = f->attrs;
    different.value[OV_TTL] = 0;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &different) == -EINVAL);
    wrong_kind = true;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &f->attrs) == -EINVAL);
    wrong_kind = false;
    missing_data = true;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &f->attrs) == -EINVAL);
    missing_data = false;
    unsupported_flags = true;
    assert(kernel_overlay_create(n->id, n->kind, f->dev, &f->attrs) == -EOPNOTSUPP);
    n = graph_find_node(g, "lmgeneve6");
    f = feature_overlay_find(n);
    assert(kernel_overlay_create(n->id, n->kind, NULL, &f->attrs) == -EOPNOTSUPP);
    unsupported_flags = false;
    graph_destroy(g);
    puts("basic native VXLAN/GENEVE: OK");
}


#define VTI "{\"id\":\"lmvti0\",\"type\":\"vti\",\"auto\":true,\"tunnel\":{"
#define VTI6 "{\"id\":\"lmvti6\",\"type\":\"vti6\",\"auto\":true,\"tunnel\":{"
#define XFRM "{\"id\":\"lmxfrm0\",\"type\":\"xfrm\",\"auto\":true,\"xfrm\":{"
static void test_ipsec(void)
{
    assert(valid(VTI REMOTE "}}"));
    assert(valid(VTI6 "\"local\":\"any\",\"remote\":\"any\",\"key\":4294967295}}"));
    assert(valid(VTI6 "\"remote\":\"::\",\"ikey\":0,\"okey\":1}}"));
    assert(!valid(VTI REMOTE6 "}}"));
    assert(!valid(VTI6 REMOTE "}}"));
    assert(!valid(VTI REMOTE ",\"ttl\":64}}"));
    assert(!valid(VTI REMOTE ",\"key\":1,\"ikey\":2}}"));
    assert(!valid(VTI REMOTE ",\"fwmark\":4294967296}}"));
    assert(!valid(TUN ",\"fwmark\":1}}"));
    assert(!valid(VTI REMOTE ",\"dev\":\"lmvti0\"}}"));
    assert(!valid(VTI REMOTE ",\"dev\":\"missing\"}}"));
    assert(!valid(XFRM "}}"));
    assert(!valid(XFRM "\"if_id\":0}}"));
    assert(!valid(XFRM "\"if_id\":4294967296}}"));
    assert(!valid(XFRM "\"if_id\":1,\"external\":true}}"));
    assert(!valid(XFRM "\"external\":true,\"dev\":\"lmsecwan\"}}"));
    assert(!valid(XFRM "\"if_id\":1,\"dev\":\"lmxfrm0\"}}"));
    assert(!valid(XFRM "\"if_id\":1,\"dev\":\"missing\"}}"));
    assert(!valid(XFRM "\"if_id\":1,\"if_id\":2}}"));
    assert(valid(XFRM "\"if_id\":4294967295,\"external\":false}}"));
    assert(valid(XFRM "\"external\":true}}"));
    assert(valid("{\"id\":\"lmxfrm0\",\"type\":\"xfrm\",\"auto\":false}"));
    assert(!valid("{\"id\":\"lmxfrm0\",\"type\":\"xfrm\",\"enabled\":true,\"auto\":true}"));
    assert(!valid("{\"id\":\"lmxfrm0\",\"type\":\"xfrm\",\"auto\":true,"
                  "\"xfrm\":{\"if_id\":1},\"master\":\"lmtunbr\"},"
                  "{\"id\":\"lmtunbr\",\"type\":\"bridge\"}"));
    assert(!valid(XFRM "\"if_id\":1,\"dev\":\"lmsecwan\"}},"
                  "{\"id\":\"lmsecwan\",\"type\":\"ethernet\",\"requires\":[\"lmxfrm0\"]}"));

    unsigned int count = creates, ports = attaches, addr_count = addresses, route_count = routes;
    struct graph *g = load("examples/basic_ipsec.json");
    assert(g);
    struct node *n = graph_find_node(g, "lmxfrm0");
    assert(n && n->topo.parent && !strcmp(n->topo.parent->id, "lmsecwan"));
    assert(graph_del_node(g, "lmsecwan") < 0);
    graph_evaluate(g);
    assert(creates == count + 5 && attaches == ports + 1 &&
           addresses == addr_count + 8 && routes == route_count + 2);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    assert(byname("lmxfrm1")->master == byname("lmsecvrf")->index);
    char path[] = "/tmp/lnmgr-ipsec-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    graph_destroy(g);
    g = load(path);
    assert(g);
    unlink(path);
    graph_evaluate(g);
    assert(creates == count + 5 && attaches == ports + 1);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    n = graph_find_node(g, "lmvti6");
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    assert(f && f->attrs.fwmark == 43 && f->attrs.ikey == 200 && f->attrs.okey == 201);
    struct tunnel_attrs different = f->attrs;
    different.fwmark++;
    assert(kernel_vti_create(n->id, n->kind, f->dev, &different, &f->ip6) == -EINVAL);
    assert(kernel_xfrm_create("lmxfrm0", "lmsecwan", 999, false) == -EINVAL);
    assert(kernel_xfrm_create("lmxfrm0", NULL, 300, false) == -EINVAL);
    assert(kernel_xfrm_create("lmxfrmext", NULL, 300, false) == -EINVAL);
    wrong_kind = true;
    assert(kernel_xfrm_create("lmxfrm1", NULL, 301, false) == -EINVAL);
    wrong_kind = false;
    missing_data = true;
    assert(kernel_xfrm_create("lmxfrm1", NULL, 301, false) == -EINVAL);
    missing_data = false;
    graph_destroy(g);

    byname("lmxfrm0")->index = 0;
    create_error = -EOPNOTSUPP;
    g = load("examples/basic_ipsec.json");
    assert(g);
    graph_evaluate(g);
    n = graph_find_node(g, "lmxfrm0");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP &&
           !strcmp(n->action_operation, "xfrm_create") && !n->activated);
    graph_destroy(g);
    create_error = 0;
    puts("basic native VTI/VTI6/XFRM: OK");
}

int main(void)
{
    assert(!valid(GRE "\"tunnel\":{}}" ));
    assert(!valid("{\"id\":\"lmgre0\",\"type\":\"gre\",\"enabled\":true,\"auto\":true}"));
    assert(!valid(GRE "\"tunnel\":{\"remote\":\"::1\"}}"));
    assert(!valid(GRE "\"tunnel\":{\"remote\":\"239.1.1.1\"}}"));
    assert(!valid(TUN ",\"local\":\"192.0.2.20\"" END));
    assert(!valid(TUN ",\"ttl\":256" END));
    assert(!valid(TUN ",\"ttl\":64,\"pmtudisc\":false" END));
    assert(!valid(TUN ",\"key\":4294967296" END));
    assert(!valid(TUN ",\"key\":0,\"ikey\":1" END));
    assert(!valid(TUN ",\"csum\":true,\"ocsum\":false" END));
    assert(!valid(TUN ",\"seq\":true,\"iseq\":true" END));
    assert(!valid(TUN ",\"remote\":\"192.0.2.21\"" END));
    assert(!valid(TUN ",\"dev\":\"lmgre0\"" END));
    assert(!valid(TUN ",\"dev\":\"missing\"" END));
    assert(!valid("{\"id\":\"lmsit0\",\"type\":\"sit\",\"tunnel\":{" REMOTE ",\"key\":1}}"));
    assert(!valid("{\"id\":\"x\",\"type\":\"ethernet\",\"tunnel\":{" REMOTE "}}"));
    assert(!valid(TUN ",\"dev\":\"x\"}},"
                  "{\"id\":\"x\",\"type\":\"ethernet\",\"requires\":[\"lmgre0\"]}"));
    assert(!valid("{\"id\":\"lmtunbr\",\"type\":\"bridge\"},"
                  GRE "\"master\":\"lmtunbr\",\"tunnel\":{" REMOTE "}}"));
    assert(valid(TUN ",\"key\":4294967295,\"ttl\":\"inherit\",\"pmtudisc\":false" END));
    assert(valid(TUN ",\"ikey\":\"255.255.255.255\",\"okey\":0,\"icsum\":false" END));
    assert(valid("{\"id\":\"lmgre0\",\"type\":\"gre\",\"auto\":false}"));

    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"lmgre0\",\"type\":\"gre\",\"enabled\":true,\"auto\":false}"));
    graph_evaluate(g);
    assert(!creates && !graph_find_node(g, "lmgre0")->activated);
    graph_destroy(g);

    g = load("examples/basic_tunnels.json");
    assert(g);
    struct node *n = graph_find_node(g, "lmgre0");
    assert(n && n->topo.parent && !strcmp(n->topo.parent->id, "lmtunwan"));
    assert(graph_del_node(g, "lmtunwan") < 0);
    /* First activation: peer/underlay and bridge are prerequisites. */
    graph_evaluate(g);
    assert(creates == 4 && attaches == 1 && addresses == 4 && routes == 1);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    assert(byname("lmgretap0")->vlans == 3);
    char path[] = "/tmp/lnmgr-tunnels-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    graph_destroy(g);
    /* Same configuration reload adopts without recreating/re-enslaving. */
    g = load(path);
    assert(g);
    unlink(path);
    graph_evaluate(g);
    assert(creates == 4 && attaches == 1 && addresses == 8 && routes == 2);
    for (struct node *p = g->nodes; p; p = p->next)
        assert(p->activated);
    n = graph_find_node(g, "lmgre0");
    const struct feat_tunnel *f = (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    assert(f && f->attrs.ikey == 100 && f->attrs.tos == 1);
    struct tunnel_attrs different = f->attrs;
    different.ikey++;
    assert(kernel_tunnel_create(n->id, n->kind, f->dev, &different) == -EINVAL);
    wrong_kind = true;
    assert(kernel_tunnel_create(n->id, n->kind, f->dev, &f->attrs) == -EINVAL);
    wrong_kind = false;
    missing_data = true;
    assert(kernel_tunnel_create(n->id, n->kind, f->dev, &f->attrs) == -EINVAL);
    missing_data = false;
    /* Explicit replacement of intent does not mutate an existing tunnel. */
    assert(!config_replace_node_json(g, TUN ",\"dev\":\"lmtunwan\",\"key\":99" END));
    graph_evaluate(g);
    assert(n->state == NODE_FAILED && n->action_errno == EINVAL && creates == 4);
    graph_destroy(g);

    /* Preserve exact create error, never attempt to activate a failed link. */
    byname("lmgre0")->index = 0;
    create_error = -ENOSPC;
    g = load("examples/basic_tunnels.json");
    assert(g);
    graph_evaluate(g);
    n = graph_find_node(g, "lmgre0");
    assert(n->state == NODE_FAILED && n->action_errno == ENOSPC &&
           !strcmp(n->action_operation, "tunnel_create") && !n->activated);
    graph_destroy(g);
    puts("basic native tunnels: OK");
    create_error = 0;
    test_ipv6();
    test_overlays();
    test_ipsec();
    return 0;
}
