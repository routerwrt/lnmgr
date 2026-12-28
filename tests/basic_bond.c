/* Bond RTNL encoding, idempotent adoption, topology and intent round-trip. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>
#include "config.h"
#include "graph.h"
#include "kernel/kernel_bond.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_vlan.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_bridge.h"

struct link {
    const char *name, *kind;
    unsigned int index, master;
    bool up;
    struct bond_attrs attrs;
};
static struct link links[] = {
    {.name="lmtest", .kind="bond"},
    {.name="lmbond0", .kind="bond"},
    {.name="lmbond1", .kind="bond"},
    {.name="lmb0a", .kind="veth"},
    {.name="lmb1a", .kind="veth"},
    {.name="lmb2a", .kind="veth"},
    {.name="lmbr0", .kind="bridge"},
    {.name="lmbond0.100", .kind="vlan"},
    {.name="eth-test", .kind="ethernet"},
};
static const uint16_t types[] = { IFLA_BOND_MODE, IFLA_BOND_MIIMON,
    IFLA_BOND_XMIT_HASH_POLICY, IFLA_BOND_AD_LACP_RATE, IFLA_BOND_MIN_LINKS };
static unsigned int creates, attaches, ups;
static int create_error, attach_error;
unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_veth_create(const char *name, const char *peer);
int __wrap_kernel_bridge_create(const char *name, bool filtering);
int __wrap_kernel_bridge_add_port(const char *name, const char *port);
int __wrap_kernel_vlan_create(const char *name, const char *parent, uint16_t vid);
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr);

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
static bool u32(unsigned int i)
{
    return i == BOND_MIIMON || i == BOND_MIN_LINKS;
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
        assert(info);
        struct rtattr *kind = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_KIND);
        assert(kind && !strcmp(RTA_DATA(kind), "bond"));
        struct rtattr *data = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
        l->attrs = (struct bond_attrs){0};
        if (data) {
            for (unsigned int i = 0; i < BOND_OPTION_COUNT; i++) {
                struct rtattr *v = find(RTA_DATA(data), RTA_PAYLOAD(data), types[i]);
                if (!v)
                    continue;
                l->attrs.mask |= 1u << i;
                assert(RTA_PAYLOAD(v) == (u32(i) ? 4u : 1u));
                if (u32(i))
                    memcpy(&l->attrs.value[i], RTA_DATA(v), 4);
                else
                    l->attrs.value[i] = *(uint8_t *)RTA_DATA(v);
            }
        }
        creates++;
        if (create_error)
            return create_error;
        create(l);
    } else {
        struct link *l = byindex(ifi->ifi_index);
        struct rtattr *m = find(a, len, IFLA_MASTER);
        assert(m && RTA_PAYLOAD(m) == 4 && !ifi->ifi_change);
        uint32_t master;
        memcpy(&master, RTA_DATA(m), 4);
        assert(!l->master && !strcmp(byindex(master)->kind, "bond"));
        attaches++;
        if (attach_error)
            return attach_error;
        /* Bond driver rejects an already-UP unattached member. */
        if (l->up)
            return -EBUSY;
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
    if (!strcmp(l->kind, "bond")) {
        struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
        for (unsigned int i = 0; i < BOND_OPTION_COUNT; i++) {
            if (!(l->attrs.mask & (1u << i)))
                continue;
            uint8_t byte = (uint8_t)l->attrs.value[i];
            put(nh, types[i], u32(i) ? (void *)&l->attrs.value[i] : (void *)&byte,
                u32(i) ? 4 : 1);
        }
        end(nh, data);
    }
    end(nh, info);
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct link *l = byname(name);
    assert(up && l->index); /* no forced-down transition */
    l->up = true;
    ups++;
    return 0;
}
int __wrap_kernel_veth_create(const char *name, const char *peer)
{
    struct link *l = byname(name);
    assert(peer && !strcmp(l->kind, "veth"));
    create(l);
    return 0;
}
int __wrap_kernel_bridge_create(const char *name, bool filtering)
{
    struct link *l = byname(name);
    assert(!filtering && !strcmp(l->kind, "bridge"));
    create(l);
    return 0;
}
int __wrap_kernel_bridge_add_port(const char *name, const char *port)
{
    struct link *br = byname(name), *l = byname(port);
    assert(br->up && l->index && !strcmp(l->kind, "bond"));
    l->master = br->index;
    return 0;
}
int __wrap_kernel_vlan_create(const char *name, const char *parent, uint16_t vid)
{
    struct link *l = byname(name), *p = byname(parent);
    assert(p->up && !strcmp(p->kind, "bond") && vid == 100);
    create(l);
    return 0;
}
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr)
{
    assert(addr && byname(name)->up);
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
    char path[] = "/tmp/lnmgr-bond-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = load(path);
    unlink(path);
    return g;
}
#define BOND "{\"id\":\"lmtest\",\"type\":\"bond\",\"enabled\":true,\"auto\":true,"
#define PORT "{\"id\":\"eth-test\",\"type\":\"ethernet\",\"master\":\"lmtest\",\"enabled\":true,\"auto\":true}"
int main(void)
{
    static const char *const modes[] = {"balance-rr","active-backup","balance-xor",
        "broadcast","802.3ad","balance-tlb","balance-alb"};
    static const char *const policies[] = {"layer2","layer3+4","layer2+3",
        "encap2+3","encap3+4","vlan+srcmac"};
    char buf[1024];
    struct link *l = byname("lmtest");
    for (unsigned int i = 0; i < ARRAY_SIZE(modes); i++) {
        snprintf(buf, sizeof(buf), BOND "\"bond\":{\"mode\":\"%s\",\"miimon\":0}}", modes[i]);
        struct graph *g = intent(buf);
        assert(g);
        graph_evaluate(g);
        assert(l->attrs.mask == 3 && l->attrs.value[BOND_MODE] == i);
        assert(graph_find_node(g,"lmtest")->activated);
        graph_destroy(g);
        l->index = 0;
    }
    for (unsigned int i = 0; i < ARRAY_SIZE(policies); i++) {
        snprintf(buf, sizeof(buf), BOND "\"bond\":{\"mode\":\"802.3ad\",\"miimon\":100,"
                 "\"xmit_hash_policy\":\"%s\",\"lacp_rate\":\"%s\",\"min_links\":2}}",
                 policies[i], i % 2 ? "fast" : "slow");
        struct graph *g = intent(buf);
        assert(g);
        graph_evaluate(g);
        assert(l->attrs.mask == 31 && l->attrs.value[BOND_MODE] == 4 &&
               l->attrs.value[BOND_MIIMON] == 100 && l->attrs.value[BOND_MIN_LINKS] == 2 &&
               l->attrs.value[BOND_XMIT_HASH_POLICY] == i && l->attrs.value[BOND_LACP_RATE] == i % 2);
        unsigned int before = creates;
        graph_evaluate(g);
        assert(creates == before);
        graph_destroy(g);
        g = intent(buf); /* Restart adopts exact settings. */
        assert(g);
        graph_evaluate(g);
        assert(creates == before && graph_find_node(g,"lmtest")->activated);
        char path[] = "/tmp/lnmgr-bond-save-XXXXXX";
        int fd = mkstemp(path);
        assert(fd >= 0 && !graph_save_json(g, fd));
        close(fd);
        struct graph *saved = load(path);
        unlink(path);
        assert(saved);
        graph_destroy(saved);
        graph_destroy(g);
        l->index = 0;
    }
    struct graph *g = load("examples/basic_bond.json");
    assert(g);
    graph_evaluate(g);
    assert(byname("lmb0a")->master == byname("lmbond0")->index);
    assert(byname("lmb1a")->master == byname("lmbond0")->index);
    assert(byname("lmb2a")->master == byname("lmbond1")->index);
    assert(!byname("lmbond1")->master && !byname("lmbond0.100")->index);
    /* Existing link observation informs the graph of the MAC inherited
     * from the first member, even while all member carriers are down. */
    struct link_attrs mac = { .address_known = true, .address = {2,0,0,0,0,1} };
    struct node *b0 = graph_find_node(g,"lmbond0");
    struct node *b1 = graph_find_node(g,"lmbond1");
    b0->link_known = b1->link_known = true;
    b0->kernel_present = b1->kernel_present = true;
    struct link_attrs zero = { .address_known = true };
    graph_observe_link_attrs(b0, &zero);
    graph_observe_link_attrs(b1, &zero);
    graph_evaluate(g);
    assert(!byname("lmbond1")->master && !byname("lmbond0.100")->index);
    graph_observe_link_attrs(b0, &mac);
    graph_observe_link_attrs(b1, &mac);
    graph_evaluate(g);
    assert(byname("lmbond1")->master == byname("lmbr0")->index);
    assert(byname("lmbond0.100")->up);
    for (struct node *n = g->nodes; n; n = n->next)
        assert(n->activated);
    unsigned int before = attaches;
    graph_destroy(g);
    g = load("examples/basic_bond.json");
    assert(g);
    b0 = graph_find_node(g,"lmbond0");
    b1 = graph_find_node(g,"lmbond1");
    b0->link_known = b1->link_known = true;
    b0->kernel_present = b1->kernel_present = true;
    graph_observe_link_attrs(b0, &mac);
    graph_observe_link_attrs(b1, &mac);
    graph_evaluate(g);
    assert(attaches == before && b0->activated && b1->activated);
    graph_destroy(g);

    /* A different live configuration is not silently rewritten. */
    g = intent(BOND "\"bond\":{\"mode\":\"active-backup\"}}");
    assert(g);
    graph_evaluate(g);
    graph_destroy(g);
    g = intent(BOND "\"bond\":{\"mode\":\"802.3ad\"}}");
    assert(g);
    graph_evaluate(g);
    assert(graph_find_node(g, "lmtest")->action_errno == EOPNOTSUPP);
    graph_destroy(g);

    /* Physical members await presence; failure is reported by the ACK. */
    g = intent(BOND "\"bond\":{\"mode\":\"active-backup\"}}," PORT);
    assert(g);
    graph_evaluate(g);
    struct node *p = graph_find_node(g, "eth-test");
    assert(!p->activated && attaches == before);
    create(byname("eth-test"));
    node_on_present(p);
    p->kernel_present = true;
    attach_error = -EBUSY;
    graph_evaluate(g);
    assert(p->state == NODE_FAILED && p->action_errno == EBUSY &&
           !strcmp(p->action_operation, "bond_add_port"));
    graph_destroy(g);
    attach_error = 0;

    /* An explicit attachment never downs an already-up device or steals
     * an existing member from another master. */
    struct link *physical = byname("eth-test");
    physical->up = true;
    assert(kernel_bond_add_port("lmtest", "eth-test") == -EBUSY);
    assert(physical->up && !physical->master);
    physical->master = byname("lmbr0")->index;
    before = attaches;
    assert(kernel_bond_add_port("lmtest", "eth-test") == -EBUSY);
    assert(attaches == before && physical->master == byname("lmbr0")->index);
    l->kind = "bridge";
    assert(kernel_bond_create("lmtest", NULL) == -EINVAL);
    assert(kernel_bond_add_port("lmtest", "eth-test") == -EINVAL);
    l->kind = "bond";

    l->index = 0;
    create_error = -EOPNOTSUPP;
    g = intent(BOND "\"bond\":{}}");
    assert(g);
    graph_evaluate(g);
    assert(graph_find_node(g,"lmtest")->action_errno == EOPNOTSUPP);
    graph_destroy(g);
    create_error = 0;

    g = intent("{\"id\":\"lmtest\",\"type\":\"bond\",\"enabled\":true,\"auto\":false}");
    assert(g);
    graph_evaluate(g);
    assert(!l->index);
    graph_destroy(g);
    assert(!intent(BOND "\"bond\":{\"mode\":\"invalid\"}}"));
    assert(!intent(BOND "\"bond\":{\"miimon\":-1}}"));
    assert(!intent(BOND "\"bond\":{\"min_links\":4294967296}}"));
    assert(!intent(BOND "\"bond\":{\"lacp_rate\":\"fast\",\"lacp_rate\":\"slow\"}}"));
    assert(!intent(BOND "\"bond\":{\"invalid\":true}}"));
    assert(!intent("{\"id\":\"eth-test\",\"type\":\"ethernet\",\"bond\":{}}"));
    puts("basic bond: OK");
    return 0;
}
