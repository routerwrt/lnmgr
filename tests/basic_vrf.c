/* Native VRF RTNL encoding, adoption, stack ordering and intent. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "graph.h"
#include "features/features_vrf.h"
#include "kernel/kernel_vrf.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_bridge.h"
#include "kernel/kernel_bond.h"
#include "kernel/kernel_vlan.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_address.h"
#include "kernel/kernel_route.h"

struct link {
    const char *name, *kind;
    unsigned int index, master;
    uint32_t table;
    bool up, self_vlan, address;
};
static struct link links[] = {
    {.name="lmvrfblue", .kind="vrf"},
    {.name="lmvrfred", .kind="vrf"},
    {.name="lmvrfbr", .kind="bridge"},
    {.name="lmvrfb0", .kind="veth"},
    {.name="lmvrfb0p", .kind="veth"},
    {.name="lmvrfd0", .kind="dummy"},
    {.name="lmvrfbond", .kind="bond"},
    {.name="lmvrfb1", .kind="veth"},
    {.name="lmvrfb1p", .kind="veth"},
    {.name="lmvrftrunk", .kind="bond"},
    {.name="lmvrft0", .kind="veth"},
    {.name="lmvrft0p", .kind="veth"},
    {.name="lmvrftrunk.100", .kind="vlan"},
    {.name="lmvrfv0", .kind="veth"},
    {.name="lmvrfv0p", .kind="veth"},
    {.name="eth-test", .kind="ethernet"},
};
static unsigned int creates, attaches, addresses, routes;
static int create_error, attach_error;
static bool missing_table, malformed_table;
unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_veth_create(const char *name, const char *peer);
int __wrap_kernel_dummy_create(const char *name);
int __wrap_kernel_bridge_create(const char *name, bool filtering);
int __wrap_kernel_bridge_add_port(const char *name, const char *port);
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid,
                                  bool untagged, bool pvid, bool self);
int __wrap_kernel_vlan_create(const char *name, const char *parent, uint16_t vid);
int __wrap_kernel_bond_create(const char *name, const struct bond_attrs *attrs);
int __wrap_kernel_bond_add_port(const char *name, const char *port);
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
static struct link *byindex(unsigned int index)
{
    assert(index && index <= ARRAY_SIZE(links));
    struct link *l = &links[index - 1];
    assert(l->index == index);
    return l;
}
static void create(struct link *l)
{
    l->index = 1 + (unsigned int)(l - links);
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
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWLINK && (nh->nlmsg_flags & NLM_F_ACK));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);
    if (nh->nlmsg_flags & NLM_F_CREATE) {
        assert(nh->nlmsg_flags & NLM_F_EXCL);
        struct link *l = byname(RTA_DATA(find(a, len, IFLA_IFNAME)));
        assert(!l->index);
        struct rtattr *info = find(a, len, IFLA_LINKINFO);
        assert(info && (info->rta_type & NLA_F_NESTED));
        struct rtattr *kind = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_KIND);
        assert(kind && !strcmp(RTA_DATA(kind), "vrf"));
        struct rtattr *data = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
        assert(data && (data->rta_type & NLA_F_NESTED));
        struct rtattr *table = find(RTA_DATA(data), RTA_PAYLOAD(data), IFLA_VRF_TABLE);
        assert(table && RTA_PAYLOAD(table) == sizeof(l->table));
        creates++;
        if (create_error)
            return create_error;
        memcpy(&l->table, RTA_DATA(table), sizeof(l->table));
        create(l);
    } else {
        struct link *l = byindex(ifi->ifi_index);
        struct rtattr *m = find(a, len, IFLA_MASTER);
        assert(m && RTA_PAYLOAD(m) == 4 && !ifi->ifi_change);
        uint32_t master;
        memcpy(&master, RTA_DATA(m), 4);
        assert(!l->master && !strcmp(byindex(master)->kind, "vrf"));
        assert(byindex(master)->up);
        attaches++;
        if (attach_error)
            return attach_error;
        l->master = master;
    }
    return 0;
}
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(size >= 256);
    struct link *l = byindex(index);
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = l->up ? 1 : 0;
    if (l->master)
        put(nh, IFLA_MASTER, &l->master, 4);
    struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
    put(nh, IFLA_INFO_KIND, l->kind, strlen(l->kind) + 1);
    if (!strcmp(l->kind, "vrf") && !missing_table) {
        struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
        put(nh, IFLA_VRF_TABLE, &l->table, malformed_table ? 2 : 4);
        end(nh, data);
    }
    end(nh, info);
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct link *l = byname(name);
    assert(up && l->index);
    if (!strcmp(l->kind,"bridge"))
        assert(l->master && l->self_vlan);
    l->up = true;
    return 0;
}
int __wrap_kernel_veth_create(const char *name, const char *peer)
{
    struct link *l = byname(name), *p = byname(peer);
    create(l);
    create(p);
    return 0;
}
int __wrap_kernel_dummy_create(const char *name)
{
    create(byname(name));
    return 0;
}
int __wrap_kernel_bridge_create(const char *name, bool filtering)
{
    assert(filtering);
    create(byname(name));
    return 0;
}
int __wrap_kernel_bridge_add_port(const char *name, const char *port)
{
    struct link *l = byname(port), *m = byname(name);
    assert(m->up && m->master && m->self_vlan && l->index);
    l->master = m->index;
    return 0;
}
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid,
                                  bool untagged, bool pvid, bool self)
{
    struct link *l = byname(name);
    assert(vid == 100 && untagged && pvid && l->master);
    if (self)
        l->self_vlan = true;
    return 0;
}
int __wrap_kernel_bond_create(const char *name, const struct bond_attrs *attrs)
{
    assert(attrs && attrs->value[BOND_MODE] == 1);
    create(byname(name));
    return 0;
}
int __wrap_kernel_bond_add_port(const char *name, const char *port)
{
    struct link *l = byname(port), *m = byname(name);
    assert(m->up && l->index);
    l->master = m->index;
    return 0;
}
int __wrap_kernel_vlan_create(const char *name, const char *parent, uint16_t vid)
{
    assert(vid == 100 && byname(parent)->up);
    create(byname(name));
    return 0;
}
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr)
{
    struct link *l = byname(name);
    assert(addr && l->up && l->master &&
           !strcmp(byindex(l->master)->kind, "vrf"));
    addresses++;
    l->address = true;
    return 0;
}
int __wrap_kernel_route_add(const char *name, const struct ip_route *route)
{
    struct link *l = byname(name);
    assert(l->up && l->master && l->address &&
           byindex(l->master)->table == route->table);
    routes++;
    return 0;
}
static struct graph *load(const char *path)
{
    struct graph *g = graph_create();
    assert(g);
    if (config_load_file(g, path) || graph_prepare(g)) {
        graph_destroy(g);
        return NULL;
    }
    return g;
}
static struct graph *intent(const char *nodes)
{
    char path[] = "/tmp/lnmgr-vrf-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = load(path);
    unlink(path);
    return g;
}
#define VRF "{\"id\":\"lmvrfblue\",\"type\":\"vrf\",\"enabled\":true,\"auto\":true,"
#define VALID VRF "\"vrf\":{\"table\":1000}}"
#define PORT "{\"id\":\"eth-test\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":true,\"master\":\"lmvrfblue\""
int main(void)
{
    struct link *blue = byname("lmvrfblue"), *red = byname("lmvrfred");
    assert(kernel_vrf_create("lmvrfblue", UINT32_MAX) == 0);
    assert(blue->table == UINT32_MAX && creates == 1);
    assert(kernel_vrf_create("lmvrfblue", UINT32_MAX) == 0 && creates == 1);
    assert(kernel_vrf_create("lmvrfblue", 1000) == -EOPNOTSUPP);
    blue->kind = "dummy";
    assert(kernel_vrf_create("lmvrfblue", UINT32_MAX) == -EINVAL);
    blue->kind = "vrf";
    missing_table = true;
    assert(kernel_vrf_create("lmvrfblue", UINT32_MAX) == -EOPNOTSUPP);
    missing_table = false;
    malformed_table = true;
    assert(kernel_vrf_create("lmvrfblue", UINT32_MAX) == -EPROTO);
    malformed_table = false;
    blue->index = 0;
    assert(!intent(VRF "\"vrf\":{}}"));
    assert(!intent("{\"id\":\"lmvrfblue\",\"type\":\"vrf\"}"));
    assert(!intent(VRF "\"vrf\":{\"table\":0}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":253}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":254}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":255}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":-1}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":4294967296}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":\"1000\"}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":1,\"table\":2}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":1000,\"extra\":1}}"));
    assert(!intent("{\"id\":\"eth-test\",\"type\":\"ethernet\",\"vrf\":{\"table\":1000}}"));
    assert(!intent(VALID "," PORT ",\"routes\":[{\"dst\":\"192.0.2.0/24\"}]}"));
    assert(!intent(VALID ",{\"id\":\"lmvrfred\",\"type\":\"vrf\",\"master\":\"lmvrfblue\",\"vrf\":{\"table\":2000}}"));
    assert(!intent(VRF "\"vrf\":{\"table\":1000},\"requires\":[\"eth-test\"]}," PORT "}"));

    struct graph *g = intent("{\"id\":\"lmvrfblue\",\"type\":\"vrf\",\"enabled\":true,\"auto\":false,\"vrf\":{\"table\":1000}}");
    assert(g);
    graph_evaluate(g);
    assert(!blue->index);
    graph_destroy(g);

    create_error = -EOPNOTSUPP;
    g = intent(VALID);
    assert(g);
    graph_evaluate(g);
    struct node *n = graph_find_node(g,"lmvrfblue");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP &&
           !strcmp(n->action_operation,"vrf_create"));
    graph_destroy(g);
    create_error = 0;

    g = load("examples/basic_vrf.json");
    assert(g);
    graph_evaluate(g);
    assert(blue->table == 1000 && red->table == 2000);
    assert(byname("lmvrfbr")->master == blue->index &&
           byname("lmvrfbr")->self_vlan &&
           byname("lmvrfb0")->master == byname("lmvrfbr")->index &&
           byname("lmvrfd0")->master == blue->index &&
           byname("lmvrfv0")->master == blue->index &&
           byname("lmvrfbond")->master == red->index &&
           byname("lmvrfb1")->master == byname("lmvrfbond")->index);
    assert(!byname("lmvrftrunk.100")->index); /* bond MAC not observed yet */
    struct node *trunk = graph_find_node(g,"lmvrftrunk");
    struct link_attrs mac = { .address_known = true, .address = {2,0,0,0,0,1} };
    trunk->link_known = trunk->kernel_present = true;
    graph_observe_link_attrs(trunk, &mac);
    graph_evaluate(g);
    assert(byname("lmvrftrunk.100")->master == red->index && routes == 4 && addresses == 7);
    for (n = g->nodes; n; n = n->next)
        assert(n->activated);
    unsigned int before = attaches, created = creates;
    char path[] = "/tmp/lnmgr-vrf-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    graph_destroy(g);
    g = load(path);
    unlink(path);
    assert(g);
    const struct feat_vrf *f = (const struct feat_vrf *)node_feature_find(
        graph_find_node(g,"lmvrfred"), FEAT_VRF);
    assert(f && f->table == 2000);
    trunk = graph_find_node(g,"lmvrftrunk");
    trunk->link_known = trunk->kernel_present = true;
    graph_observe_link_attrs(trunk, &mac);
    graph_evaluate(g);
    assert(attaches == before && creates == created && routes == 8);
    for (n = g->nodes; n; n = n->next)
        assert(n->activated);
    /* A manual nomaster does not re-arm an activated node. */
    struct link *dummy = byname("lmvrfd0");
    dummy->master = 0;
    graph_observe_link(graph_find_node(g,"lmvrfd0"), dummy->index, 0);
    graph_evaluate(g);
    assert(attaches == before && !dummy->master && routes == 8);
    graph_destroy(g);

    /* Physical port awaits arrival, and a kernel rejection is observable. */
    g = intent(VALID "," PORT "}");
    assert(g);
    graph_evaluate(g);
    n = graph_find_node(g,"eth-test");
    assert(!n->activated && attaches == before);
    struct link *eth = byname("eth-test");
    create(eth);
    node_on_present(n);
    n->kernel_present = true;
    attach_error = -EBUSY;
    graph_evaluate(g);
    assert(n->state == NODE_FAILED && n->action_errno == EBUSY &&
           !strcmp(n->action_operation,"vrf_add_port"));
    graph_destroy(g);
    attach_error = 0;
    /* Passive member intent cannot trigger attachment or link-up. */
    g = intent(VALID ",{\"id\":\"eth-test\",\"type\":\"ethernet\",\"master\":\"lmvrfblue\",\"enabled\":true,\"auto\":false}");
    assert(g);
    n = graph_find_node(g,"eth-test");
    node_on_present(n);
    n->kernel_present = true;
    graph_evaluate(g);
    assert(!eth->up && !eth->master && !n->activated);
    graph_destroy(g);
    eth->master = red->index;
    before = attaches;
    assert(kernel_vrf_add_port("lmvrfblue",1000,"eth-test") == -EBUSY);
    assert(kernel_vrf_add_port("lmvrfblue",2000,"eth-test") == -EOPNOTSUPP);
    assert(attaches == before && eth->master == red->index);
    puts("basic VRF: OK");
    return 0;
}
