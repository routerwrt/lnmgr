/* Native MACVLAN/IPVLAN creation, adoption, validation and SAVE. */
#include <assert.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>
#include "config.h"
#include "graph.h"
#include "features/features_macipvlan.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_macipvlan.h"

struct link {
    const char *name, *kind;
    unsigned int index, parent;
    uint32_t mode;
    uint16_t flags;
    bool up;
};
static struct link links[] = {
    {.name="lower", .kind="veth", .index=1},
    {.name="lower2", .kind="veth", .index=2},
    {.name="test", .kind="macvlan"},
    {.name="sibling", .kind="ipvlan"},
};
static unsigned int creates, ups;
static int create_error;
static struct if_nameindex names[ARRAY_SIZE(links)+1];

unsigned int __wrap_if_nametoindex(const char *name);
struct if_nameindex *__wrap_if_nameindex(void);
void __wrap_if_freenameindex(struct if_nameindex *p);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_link_set_updown(const char *name, bool up);

static struct link *byname(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (!strcmp(links[i].name, name))
            return &links[i];
    assert(!"unexpected name");
    return NULL;
}
unsigned int __wrap_if_nametoindex(const char *name)
{
    struct link *l = byname(name);
    if (!l->index)
        errno = ENODEV;
    return l->index;
}
struct if_nameindex *__wrap_if_nameindex(void)
{
    memset(names, 0, sizeof(names));
    size_t n = 0;
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (links[i].index)
            names[n++] = (struct if_nameindex){
                .if_index = links[i].index, .if_name = (char *)links[i].name,
            };
    return names;
}
void __wrap_if_freenameindex(struct if_nameindex *p)
{
    assert(p == names);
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
    assert(nh->nlmsg_type == RTM_NEWLINK);
    assert(nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);
    struct link *l = byname(RTA_DATA(find(a, len, IFLA_IFNAME)));
    assert(!l->index);
    struct rtattr *parent = find(a, len, IFLA_LINK);
    assert(parent && RTA_PAYLOAD(parent) == 4);
    memcpy(&l->parent, RTA_DATA(parent), 4);
    struct rtattr *info = find(a, len, IFLA_LINKINFO);
    assert(info);
    struct rtattr *kind = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_KIND);
    struct rtattr *data = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
    assert(kind && data);
    bool ipvlan = !strcmp(RTA_DATA(kind), "ipvlan");
    assert(ipvlan || !strcmp(RTA_DATA(kind), "macvlan"));
    l->kind = ipvlan ? "ipvlan" : "macvlan";
    struct rtattr *m = find(RTA_DATA(data), RTA_PAYLOAD(data),
                            ipvlan ? IFLA_IPVLAN_MODE : IFLA_MACVLAN_MODE);
    assert(m && RTA_PAYLOAD(m) == (ipvlan ? 2u : 4u));
    if (ipvlan) {
        uint16_t v;
        memcpy(&v, RTA_DATA(m), 2);
        l->mode = v;
    } else {
        memcpy(&l->mode, RTA_DATA(m), 4);
    }
    struct rtattr *f = find(RTA_DATA(data), RTA_PAYLOAD(data),
                            ipvlan ? IFLA_IPVLAN_FLAGS : IFLA_MACVLAN_FLAGS);
    l->flags = 0;
    if (f) {
        assert(RTA_PAYLOAD(f) == 2);
        memcpy(&l->flags, RTA_DATA(f), 2);
    } else {
        assert(!ipvlan);
    }
    creates++;
    if (create_error)
        return create_error;
    l->index = (unsigned int)(l - links) + 1;
    return 0;
}

int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(index > 0 && (size_t)index <= ARRAY_SIZE(links));
    struct link *l = &links[index - 1];
    assert(l->index == (unsigned int)index && size >= 128);
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    nh->nlmsg_type = RTM_NEWLINK;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    if (l->parent)
        put(nh, IFLA_LINK, &l->parent, 4);
    struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
    put(nh, IFLA_INFO_KIND, l->kind, strlen(l->kind) + 1);
    struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
    if (!strcmp(l->kind, "ipvlan") || !strcmp(l->kind, "ipvtap")) {
        uint16_t mode = l->mode;
        put(nh, IFLA_IPVLAN_MODE, &mode, 2);
        put(nh, IFLA_IPVLAN_FLAGS, &l->flags, 2);
    } else if (!strcmp(l->kind, "macvlan")) {
        put(nh, IFLA_MACVLAN_MODE, &l->mode, 4);
        put(nh, IFLA_MACVLAN_FLAGS, &l->flags, 2);
    }
    end(nh, data);
    end(nh, info);
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    assert(up);
    struct link *l = byname(name);
    assert(l->index);
    l->up = true;
    ups++;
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

#define LOWER "{\"id\":\"lower\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":false}"
#define MAC "{\"id\":\"test\",\"type\":\"macvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true"
#define IP "{\"id\":\"test\",\"type\":\"ipvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true"
static struct graph *intent(const char *nodes)
{
    char path[] = "/tmp/lnmgr-macipvlan-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s,%s]}", LOWER, nodes) > 0);
    close(fd);
    struct graph *g = load(path);
    unlink(path);
    return g;
}
static void ready(struct graph *g)
{
    struct node *p = graph_find_node(g, "lower");
    node_on_present(p);
    p->kernel_present = true;
    graph_evaluate(g);
}
static void roundtrip(struct graph *g)
{
    char path[] = "/tmp/lnmgr-macipvlan-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    struct graph *saved = load(path);
    unlink(path);
    assert(saved);
    struct node *n = graph_find_node(g, "test");
    struct node *s = graph_find_node(saved, "test");
    struct macipvlan_attrs a, b;
    feature_macipvlan_attrs(n, &a);
    feature_macipvlan_attrs(s, &b);
    assert(a.mode == b.mode && a.flags == b.flags &&
           a.mode_set == b.mode_set && a.flags_set == b.flags_set);
    assert(!strcmp(s->topo.parent->id, "lower") && !s->topo.vid);
    graph_destroy(saved);
}
int main(void)
{
    const char *const mac_modes[] = {"private", "vepa", "bridge", "passthru"};
    const char *const ip_modes[] = {"l2", "l3", "l3s"};
    const char *const ip_flags[] = {"bridge", "private", "vepa"};
    char buf[1024];
    struct link *l = byname("test");
    for (unsigned int i = 0; i < ARRAY_SIZE(mac_modes); i++) {
        snprintf(buf, sizeof(buf), MAC ",\"macvlan\":{\"mode\":\"%s\"%s}}",
                 mac_modes[i], i == 3 ? ",\"nopromisc\":true" : "");
        struct graph *g = intent(buf);
        assert(g);
        graph_evaluate(g);
        assert(!l->index);
        ready(g);
        assert(l->up && l->parent == 1 && l->mode == (1u << i) &&
               l->flags == (i == 3 ? MACVLAN_FLAG_NOPROMISC : 0));
        roundtrip(g);
        unsigned int before = creates;
        graph_evaluate(g);
        assert(creates == before);
        graph_destroy(g);
        g = intent(buf);
        assert(g);
        ready(g);
        assert(creates == before && graph_find_node(g,"test")->activated);
        graph_destroy(g);
        l->index = 0;
    }
    struct graph *mac_default = intent(MAC "}");
    assert(mac_default);
    ready(mac_default);
    assert(l->mode == MACVLAN_MODE_VEPA && !l->flags);
    roundtrip(mac_default);
    graph_destroy(mac_default);
    l->index = 0;
    mac_default = intent(MAC ",\"macvlan\":{\"mode\":\"passthru\",\"nopromisc\":false}}");
    assert(mac_default);
    ready(mac_default);
    assert(l->mode == MACVLAN_MODE_PASSTHRU && !l->flags);
    roundtrip(mac_default);
    graph_destroy(mac_default);
    l->index = 0;

    for (unsigned int i = 0; i < ARRAY_SIZE(ip_modes); i++)
        for (unsigned int j = 0; j < ARRAY_SIZE(ip_flags); j++) {
            snprintf(buf, sizeof(buf), IP ",\"ipvlan\":{\"mode\":\"%s\",\"flag\":\"%s\"}}",
                     ip_modes[i], ip_flags[j]);
            struct graph *g = intent(buf);
            assert(g);
            ready(g);
            assert(l->up && l->parent == 1 && l->mode == i && l->flags == j);
            roundtrip(g);
            graph_destroy(g);
            l->index = 0;
        }
    struct graph *g = intent(IP "}");
    assert(g);
    ready(g);
    assert(l->mode == IPVLAN_MODE_L3 && l->flags == 0);
    roundtrip(g);
    graph_destroy(g);
    /* Existing link: wrong kind, lower, or settings must never be mutated. */
    struct macipvlan_attrs attrs = { .mode = IPVLAN_MODE_L3 };
    unsigned int before = creates;
    assert(!kernel_macipvlan_create("test", "lower", true, &attrs));
    assert(kernel_macipvlan_create("test", "lower2", true, &attrs) == -EINVAL);
    assert(kernel_macipvlan_create("test", "lower", false, &attrs) == -EINVAL);
    attrs.mode = IPVLAN_MODE_L2;
    assert(kernel_macipvlan_create("test", "lower", true, &attrs) == -EINVAL);
    l->index = 0;
    struct link *s = byname("sibling");
    s->index = 4;
    s->parent = 1;
    s->mode = IPVLAN_MODE_L3;
    assert(kernel_macipvlan_create("test", "lower", true, &attrs) == -EBUSY);
    attrs.mode = IPVLAN_MODE_L3;
    attrs.flags = IPVLAN_F_PRIVATE;
    assert(kernel_macipvlan_create("test", "lower", true, &attrs) == -EBUSY);
    assert(creates == before);
    attrs.flags = 0;
    assert(!kernel_macipvlan_create("test", "lower", true, &attrs));
    s->index = l->index = 0;

    create_error = -EOPNOTSUPP;
    g = intent(MAC "}");
    assert(g);
    ready(g);
    struct node *n = graph_find_node(g,"test");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP &&
           !strcmp(n->action_operation,"macvlan_create"));
    graph_destroy(g);
    create_error = 0;

    g = intent("{\"id\":\"test\",\"type\":\"macvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":false}");
    assert(g);
    ready(g);
    assert(!l->index && !graph_find_node(g,"test")->activated);
    graph_destroy(g);
    assert(!intent(MAC ",\"macvlan\":{\"mode\":\"source\"}}"));
    assert(!intent(MAC ",\"macvlan\":{\"mode\":\"bridge\",\"nopromisc\":true}}"));
    assert(!intent(MAC ",\"macvlan\":{\"mode\":\"passthru\",\"nopromisc\":1}}"));
    assert(!intent(MAC ",\"macvlan\":{\"mode\":\"bridge\",\"mode\":\"vepa\"}}"));
    assert(!intent(IP ",\"ipvlan\":{\"flag\":\"invalid\"}}"));
    assert(!intent(IP ",\"ipvlan\":{\"mode\":\"l4\"}}"));
    assert(!intent(IP ",\"address\":\"02:00:00:00:00:01\"}"));
    assert(!intent(MAC ",\"ipvlan\":{}}"));
    assert(!intent("{\"id\":\"test\",\"type\":\"macvlan\"}"));
    assert(!intent(IP ",\"ipvlan\":{\"mode\":\"l2\"}},"
                   "{\"id\":\"sibling\",\"type\":\"ipvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true}"));
    assert(!intent(MAC ",\"macvlan\":{\"mode\":\"passthru\"}},"
                   "{\"id\":\"sibling\",\"type\":\"macvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true}"));
    assert(!intent(MAC "},"
                   "{\"id\":\"sibling\",\"type\":\"ipvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true}"));
    g = intent(IP "}");
    assert(g);
    assert(config_add_node_json(g,
        "{\"id\":\"sibling\",\"type\":\"ipvlan\",\"parent\":\"lower\",\"enabled\":true,\"auto\":true,\"ipvlan\":{\"flag\":\"private\"}}") < 0);
    assert(!graph_find_node(g,"sibling"));
    graph_destroy(g);
    puts("basic macvlan/ipvlan: OK");
    return 0;
}
