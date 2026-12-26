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
        ((char *)RTA_DATA(nested(info, IFLA_INFO_KIND)))[0] = 'x';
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
    if (missing_data)
        nested(info, IFLA_INFO_DATA)->rta_type = IFLA_INFO_UNSPEC;
    return 0;
}

int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct link *l = byname(name);
    assert(up && l->index);
    if (l == &links[1] || l == byname("lm6tap0"))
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
    return 0;
}
